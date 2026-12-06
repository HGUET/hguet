//! Locked production and fuzz crypto metadata policy.
use crate::{require, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn check(metadata: &Value) -> Result<()> {
    let packages = metadata["packages"].as_array().ok_or("missing packages")?;
    let nodes = metadata["resolve"]["nodes"]
        .as_array()
        .ok_or("missing resolved nodes")?;
    for (name, expected) in [("ed25519-dalek", "3.0.0"), ("curve25519-dalek", "5.1.0")] {
        let matching = packages
            .iter()
            .filter(|pkg| pkg["name"] == name)
            .collect::<Vec<_>>();
        let mut versions = BTreeSet::new();
        for pkg in &matching {
            versions.insert(pkg["version"].as_str().ok_or("missing version")?);
        }
        require(
            versions == BTreeSet::from([expected]),
            format!("{name}: expected {expected}, found {versions:?}"),
        )?;
        for pkg in matching {
            let id = pkg["id"].as_str().ok_or("missing package ID")?;
            let found = nodes
                .iter()
                .filter(|node| node["id"] == id)
                .collect::<Vec<_>>();
            require(
                found.len() == 1,
                format!("{id}: missing or duplicate resolve node"),
            )?;
            let features = found[0]["features"]
                .as_array()
                .ok_or("missing resolved features")?;
            require(
                features
                    .iter()
                    .all(|feature| feature.is_string() && feature != "legacy_compatibility"),
                format!("{id}: forbidden or invalid feature"),
            )?;
        }
    }
    Ok(())
}

pub(super) fn run(dir: &Path) -> Result<()> {
    for name in ["metadata.json", "fuzz-metadata.json"] {
        let path = dir.join(name);
        require(
            fs::metadata(&path)?.len() <= 64_000_000,
            "oversized metadata",
        )?;
        check(&serde_json::from_slice(&fs::read(path)?)?)?;
        println!("{name}: pinned crypto and no legacy_compatibility PASS");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_crypto_versions_and_resolved_features() -> Result<()> {
        let good = json!({"packages":[{"name":"ed25519-dalek","version":"3.0.0","id":"ed"},{"name":"curve25519-dalek","version":"5.1.0","id":"curve"}],"resolve":{"nodes":[{"id":"ed","features":[]},{"id":"curve","features":["alloc"]}]}});
        check(&good)?;
        let mut bad = good.clone();
        bad["packages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"curve25519-dalek","version":"4.1.3","id":"old"}));
        assert!(check(&bad).is_err());
        let mut bad = good.clone();
        bad["resolve"]["nodes"][0]["features"] = json!(["legacy_compatibility"]);
        assert!(check(&bad).is_err());
        let mut bad = good;
        bad["resolve"]["nodes"].as_array_mut().unwrap().pop();
        assert!(check(&bad).is_err());
        Ok(())
    }
}
