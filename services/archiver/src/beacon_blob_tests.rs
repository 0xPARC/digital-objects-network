use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use alloy::primitives::{Address, Bytes};
use axum::{
    extract::RawQuery, http::StatusCode, response::IntoResponse, routing::get, Json, Router,
};
use eth_clients::{beacon::types::BlobsResponse, common::ErrorResponse};

use super::*;

fn blob(identifier: u8) -> HeapBlob {
    HeapBlob::from_bytes(Bytes::from(
        payload::blob::encode_simple_blob(&[identifier])
            .unwrap()
            .to_vec(),
    ))
    .unwrap()
}

#[tokio::test]
async fn downloaded_blobs_keep_their_hashes_in_global_commitment_order() {
    assert_downloads(&[0, 1, 0], &[1, 0], &[]).await;
}

#[tokio::test]
async fn duplicate_missing_blob_hashes_are_requested_once() {
    assert_downloads(&[0, 0], &[0, 0], &[]).await;
}

#[tokio::test]
async fn cached_and_downloaded_blobs_keep_their_hashes() {
    assert_downloads(&[0, 1, 2, 0], &[2, 0, 1], &[1]).await;
}

pub(super) async fn assert_downloads(block_identifiers: &[u8], requested: &[u8], cached: &[u8]) {
    let commitments =
        std::array::from_fn::<_, 4, _>(|index| KzgCommitment::repeat_byte(index as u8 + 1));
    let hashes = commitments.map(|commitment| kzg_to_versioned_hash(commitment.as_ref()));
    let received = Arc::new(Mutex::new(Vec::<Vec<B256>>::new()));
    let server_received = received.clone();
    let global = block_identifiers.to_vec();
    let app = Router::new().route(
        "/eth/v1/beacon/blobs/{block_id}",
        get(move |RawQuery(query): RawQuery| {
            let received = server_received.clone();
            let global = global.clone();
            async move {
                let requested =
                    url::form_urlencoded::parse(query.as_deref().unwrap_or("").as_bytes())
                        .filter(|(name, _)| name == "versioned_hashes")
                        .map(|(_, value)| value.parse::<B256>().unwrap())
                        .collect::<Vec<_>>();
                received.lock().unwrap().push(requested.clone());
                if requested.iter().copied().collect::<HashSet<_>>().len() != requested.len() {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(ErrorResponse::new(400, "versioned_hashes must be unique")),
                    )
                        .into_response();
                }
                let mut selected = Vec::new();
                for identifier in global {
                    if requested.contains(&hashes[identifier as usize])
                        && !selected.contains(&identifier)
                    {
                        selected.push(identifier);
                    }
                }
                Json(BlobsResponse {
                    data: selected.into_iter().map(blob).collect(),
                })
                .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let home = tempfile::tempdir().unwrap();
    let node = Node::new(Config {
        blobs_path: home.path().to_str().unwrap().to_string(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        init_start_slot: 1,
        rpc_url: url.clone(),
        beacon_url: url,
        filter_address: Address::ZERO,
    })
    .await
    .unwrap();
    let header = BlockHeader {
        root: B256::repeat_byte(9),
        parent_root: B256::ZERO,
        slot: 1,
    };
    let at_first_position = |identifier| {
        block_identifiers
            .iter()
            .position(|candidate| *candidate == identifier)
            .unwrap()
    };
    let cached_blobs = cached
        .iter()
        .copied()
        .collect::<HashSet<_>>()
        .into_iter()
        .map(|identifier| {
            (
                at_first_position(identifier),
                hashes[identifier as usize],
                blob(identifier),
            )
        })
        .collect::<Vec<_>>();
    node.store
        .store_blobs_disk(&header, &cached_blobs)
        .await
        .unwrap();
    let global = block_identifiers
        .iter()
        .map(|identifier| {
            (
                hashes[*identifier as usize],
                commitments[*identifier as usize],
            )
        })
        .collect::<Vec<_>>();
    let requested_hashes = requested
        .iter()
        .map(|identifier| hashes[*identifier as usize])
        .collect::<Vec<_>>();
    let first = node.get_blobs(&header, &global, &requested_hashes).await;
    let second = node.get_blobs(&header, &global, &requested_hashes).await;
    server.abort();
    let first = first.unwrap();
    let second = second.unwrap();
    let expected_multiplicity =
        requested
            .iter()
            .fold(HashMap::<B256, usize>::new(), |mut counts, identifier| {
                *counts.entry(hashes[*identifier as usize]).or_default() += 1;
                counts
            });
    for actual in [&first, &second] {
        let mut multiplicity = HashMap::<B256, usize>::new();
        for (index, hash, actual_blob) in actual.iter() {
            *multiplicity.entry(*hash).or_default() += 1;
            let identifier = hashes
                .iter()
                .position(|candidate| candidate == hash)
                .unwrap() as u8;
            assert_eq!(*index, at_first_position(identifier));
            assert!(
                actual_blob.inner() == blob(identifier).inner(),
                "blob bytes do not match their versioned hash"
            );
        }
        assert_eq!(multiplicity, expected_multiplicity);
    }
    let stored = node.store.load_blobs_disk(&header.root).await.unwrap();
    let expected_stored = requested
        .iter()
        .chain(cached)
        .copied()
        .collect::<HashSet<_>>();
    assert_eq!(stored.len(), expected_stored.len());
    for identifier in expected_stored {
        let (index, _, actual_blob) = stored
            .iter()
            .find(|(_, hash, _)| *hash == hashes[identifier as usize])
            .unwrap();
        assert_eq!(*index, at_first_position(identifier));
        assert!(
            actual_blob.inner() == blob(identifier).inner(),
            "stored bytes do not match their versioned hash"
        );
    }
    let expected_fetch = requested
        .iter()
        .any(|identifier| !cached.contains(identifier));
    assert_eq!(received.lock().unwrap().len(), usize::from(expected_fetch));
}
