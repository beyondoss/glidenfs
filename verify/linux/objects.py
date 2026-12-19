"""Fingerprint the full contents of a small, disposable, unversioned MinIO bucket."""

import hashlib
import json
import re
import subprocess
import sys
from urllib.parse import quote
from xml.etree import ElementTree


def inventory(get):
    version = ElementTree.fromstring(get("?versioning="))
    if version.tag.split("}")[-1] != "VersioningConfiguration" or len(version):
        raise ValueError("expected unversioned fixture bucket")
    listing = ElementTree.fromstring(get("?list-type=2"))
    if (listing.tag.split("}")[-1] != "ListBucketResult"
            or listing.findtext("{*}Name") != "fixture"
            or listing.findtext("{*}IsTruncated") != "false"
            or listing.find("{*}NextContinuationToken") is not None
            or listing.find("{*}CommonPrefixes") is not None):
        raise ValueError("expected complete fixture object list")
    rows = {}
    for item in listing.findall("{*}Contents"):
        key = item.findtext("{*}Key")
        etag = item.findtext("{*}ETag")
        modified = item.findtext("{*}LastModified")
        if not key or key in rows or not etag or not modified:
            raise ValueError("duplicate key or incomplete object metadata")
        if any(part in (".", "..") for part in key.split("/")):
            raise ValueError("ambiguous fixture object path")
        data = get("/" + quote(key, safe="/"))
        if len(data) != int(item.findtext("{*}Size")):
            raise ValueError("incomplete object")
        rows[key] = dict(size=len(data), etag=etag, modified=modified,
                         sha256=hashlib.sha256(data).hexdigest())
    if not rows or len(rows) != int(listing.findtext("{*}KeyCount")):
        raise ValueError("empty or incomplete inventory")
    return rows


def main():
    port = int(sys.argv[1])
    token = sys.stdin.readline().rstrip("\n")
    if not 30000 <= port <= 31383 or not re.fullmatch("[0-9a-f]{48}", token):
        sys.exit("expected disposable fixture")

    def get(path):
        reply = subprocess.check_output([
            "/usr/bin/curl", "-q", "--noproxy", "*", "-fsS", "--max-time", "10",
            "--aws-sigv4", "aws:amz:us-east-1:s3", "--config", "-", "--globoff",
            "-w", "%{http_code}", f"http://127.0.0.1:{port}/fixture{path}",
        ], input=f'user = "fixture:{token}"\n'.encode())
        if not reply.endswith(b"200"):
            raise ValueError("expected a complete HTTP 200 response")
        return reply[:-3]

    print(json.dumps(inventory(get), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
