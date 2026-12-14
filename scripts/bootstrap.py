"""Offline local PKI/credential bootstrap. Does not talk to a cluster or print secrets
except when deliberately emitting Secret documents on stdout for kubectl apply.
"""

from __future__ import annotations

import argparse
import datetime as dt
import secrets
import sys
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
NOW = dt.datetime.now(dt.timezone.utc)


def private(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())


def generate() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def certificate(name: str, authority: tuple | None = None, dns: tuple[str, ...] = ()) -> tuple:
    key = generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer, issuer = (authority[0], authority[1].subject) if authority else (key, subject)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(NOW - dt.timedelta(minutes=5))
        .not_valid_after(NOW + dt.timedelta(days=90 if authority else 365))
        .add_extension(
            x509.BasicConstraints(ca=authority is None, path_length=0 if authority is None else None),
            critical=True,
        )
    )
    if authority:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH if dns else ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        if dns:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(v) for v in dns]), critical=False
            )
    return key, builder.sign(signer, hashes.SHA256())


def certfiles(pair: tuple, ca: tuple) -> dict[str, str]:
    return {
        "tls.key": private(pair[0]).decode(),
        "tls.crt": pair[1].public_bytes(ser.Encoding.PEM).decode(),
        "ca.crt": ca[1].public_bytes(ser.Encoding.PEM).decode(),
    }


def bundle(ns: str, fixtures: bool) -> dict[str, dict[str, str]]:
    ca = certificate("KubeShield local CA")
    db, owner, cache = [secrets.token_hex(32) for _ in range(3)]
    storage = "timescaledb:5432/kubeshield"
    redis = f"redis://:{cache}@redis:6379/0"
    data = {
        "kubeshield-runtime": {
            "DATABASE_URL": f"postgresql+psycopg://ks_runtime:{db}@" + storage,
            "REDIS_URL": redis,
        },
        "kubeshield-database": {
            "DATABASE_URL": f"postgresql+psycopg://ks_owner:{owner}@" + storage,
            "POSTGRES_PASSWORD": owner,
            "KS_RUNTIME_PASSWORD": db,
        },
        "kubeshield-cache": {
            "REDISCLI_AUTH": cache,
            "redis.conf": f"bind 0.0.0.0\nprotected-mode yes\nappendonly yes\nappendfsync everysec\nmaxmemory 400mb\nmaxmemory-policy noeviction\nrequirepass {cache}\ndir /data\n",
        },
        "kubeshield-agent-tls": certfiles(certificate("kubeshield-agent", ca), ca),
    }
    if fixtures:
        data["kubeshield-simulator-tls"] = certfiles(certificate("kubeshield-simulator", ca), ca)
    for name, svc in (("detector", "detection-engine"), ("admission", "response-controller")):
        dns = (svc, f"{svc}.{ns}", f"{svc}.{ns}.svc", f"{svc}.{ns}.svc.cluster.local")
        data["kubeshield-" + name + "-tls"] = certfiles(certificate(svc, ca, dns), ca)
    return data


def lab(data: dict, root: Path) -> None:
    root.mkdir(mode=0o700, exist_ok=False)

    def write(file: Path, text: str, volume: bool = False) -> None:
        file.write_text(text)
        file.chmod(0o444 if volume else 0o600)

    def env(name: str, values: dict) -> None:
        write(root / (name + ".env"), "".join(f"{k}={v}\n" for k, v in values.items()))

    runtime = data["kubeshield-runtime"]
    owner = data["kubeshield-database"]
    cache = data["kubeshield-cache"]
    env("runtime", runtime)
    env("owner", {k: v for k, v in owner.items() if k != "DATABASE_URL"})
    env(
        "migrate",
        {"DATABASE_URL": owner["DATABASE_URL"], "REDIS_URL": runtime["REDIS_URL"], "KS_MODE": "lab"},
    )
    env("cache", {"REDISCLI_AUTH": cache["REDISCLI_AUTH"]})
    write(root / "redis.conf", cache["redis.conf"], True)
    issuer = generate()
    write(root / "issuer.key", private(issuer).decode())
    write(
        root / "issuer.pub",
        issuer.public_key()
        .public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        .decode(),
        True,
    )
    webca = certificate("KubeShield Compose")
    local = certificate("localhost", webca, ("localhost",))
    for folder, files in [
        ("server", data["kubeshield-detector-tls"]),
        ("simulator", data["kubeshield-simulator-tls"]),
        ("dashboard", certfiles(local, webca)),
    ]:
        (root / folder).mkdir(mode=0o755)
        (root / folder).chmod(0o755)
        for name, contents in files.items():
            write(root / folder / name, contents, True)
    write(
        root / "nginx.conf",
        (ROOT / "dashboard/nginx.conf")
        .read_text()
        .replace(
            "listen 8080;",
            "listen 8443 ssl;\n ssl_certificate /etc/dashboard/tls.crt;\n ssl_certificate_key /etc/dashboard/tls.key;",
        ),
        True,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["lab", "token", "kubernetes"])
    parser.add_argument("--namespace", default="kubeshield-system")
    parser.add_argument("--fixtures", action="store_true")
    args = parser.parse_args()
    root = ROOT / ".secrets"
    if args.action == "token":
        import jwt

        if not (root / "issuer.key").is_file():
            parser.error("initialize the isolated lab first")
        print(
            jwt.encode(
                {
                    "sub": "lab-operator",
                    "iss": "https://lab.kubeshield.invalid",
                    "aud": "kubeshield",
                    "email_verified": True,
                    "amr": ["mfa"],
                    "iat": NOW,
                    "exp": NOW + dt.timedelta(minutes=8),
                },
                (root / "issuer.key").read_bytes(),
                algorithm="RS256",
            )
        )
        return
    if args.action == "lab" and root.exists():
        parser.error("Existing .secrets directory: refusing to overwrite credentials")
    if args.action == "kubernetes" and sys.stdout.isatty():
        parser.error("Secret output must be piped directly to kubectl create -f -")
    data = bundle(args.namespace, args.action == "lab" or args.fixtures)
    if args.action == "lab":
        lab(data, root)
        return
    docs = [
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": name, "namespace": args.namespace},
            "type": "Opaque",
            "stringData": items,
        }
        for name, items in data.items()
    ]
    yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)


if __name__ == "__main__":
    main()
