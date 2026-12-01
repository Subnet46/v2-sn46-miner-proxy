#!/usr/bin/env python3
"""Writes a one-layer OCI image of the proxy binary, byte for byte the same for the same binary.

  oci.py <binary> <layout dir> <tag>     prints the manifest digest

The layer is an uncompressed tar with fixed names, modes, owners and times; the config's dates
are the epoch. Entrypoint /usr/local/bin/sn46-proxy, port 8443, user 65532 (nobody).
"""
import hashlib, io, json, os, sys, tarfile

binary, layout, tag = sys.argv[1], sys.argv[2], sys.argv[3]

def blob(data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    os.makedirs(f"{layout}/blobs/sha256", exist_ok=True)
    with open(f"{layout}/blobs/sha256/{digest}", "wb") as f:
        f.write(data)
    return f"sha256:{digest}"

def entry(name, data=None, mode=0o755, kind=tarfile.REGTYPE):
    info = tarfile.TarInfo(name)
    info.type, info.mode, info.mtime, info.uid, info.gid = kind, mode, 0, 0, 0
    info.uname = info.gname = ""
    if data is not None:
        info.size = len(data)
    return info, (io.BytesIO(data) if data is not None else None)

layer_buf = io.BytesIO()
with tarfile.open(fileobj=layer_buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
    for d in ["usr", "usr/local", "usr/local/bin", "tmp"]:
        tar.addfile(*entry(d, mode=0o1777 if d == "tmp" else 0o755, kind=tarfile.DIRTYPE))
    tar.addfile(*entry("usr/local/bin/sn46-proxy", open(binary, "rb").read()))
layer = layer_buf.getvalue()
layer_digest = blob(layer)
config = {
    "architecture": "amd64",
    "os": "linux",
    "created": "1970-01-01T00:00:00Z",
    "config": {
        "Entrypoint": ["/usr/local/bin/sn46-proxy"],
        "ExposedPorts": {"8443/tcp": {}},
        "User": "65532:65532",
    },
    "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
    "history": [{"created": "1970-01-01T00:00:00Z", "created_by": "images/oci.py"}],
}
config_bytes = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
config_digest = blob(config_bytes)
manifest = {
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
               "digest": config_digest, "size": len(config_bytes)},
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest, "size": len(layer)}],
}
manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
manifest_digest = blob(manifest_bytes)
index = {
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.index.v1+json",
    "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                   "digest": manifest_digest, "size": len(manifest_bytes),
                   "annotations": {"io.containerd.image.name": f"docker.io/library/{tag}",
                                   "org.opencontainers.image.ref.name": tag.split(":")[-1]}}],
}
with open(f"{layout}/index.json", "w") as f:
    json.dump(index, f, sort_keys=True, separators=(",", ":"))
with open(f"{layout}/oci-layout", "w") as f:
    f.write('{"imageLayoutVersion":"1.0.0"}')
# The docker-archive view of the same blobs, so `docker load` takes it; not part of the digest.
docker = [{"Config": f"blobs/sha256/{config_digest.split(':')[1]}", "RepoTags": [tag],
           "Layers": [f"blobs/sha256/{layer_digest.split(':')[1]}"]}]
with open(f"{layout}/manifest.json", "w") as f:
    json.dump(docker, f, sort_keys=True, separators=(",", ":"))
print(manifest_digest)
