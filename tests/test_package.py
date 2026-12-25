from importlib.metadata import metadata

import beaconwarden


def test_metadata_matches_package() -> None:
    meta = metadata("beaconwarden")
    assert meta["Version"] == beaconwarden.__version__
    assert meta["Author"] == beaconwarden.__author__ == "Kevin Alfredo"
