"""Generate ephemeral Redis 7 TLS certificates and least-privilege ACL file for local tests.

Never commit generated keys, certificates, or passwords to Git.
"""
import argparse
import datetime
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _generate_ca_and_server_cert(out_dir: Path, san_dns: list[str], san_ips: list[str]) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'agent-gateway-redis-test-ca')])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = ec.generate_private_key(ec.SECP256R1())
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'redis-tls')])
    sans: list[x509.GeneralName] = [x509.DNSName(name) for name in san_dns]
    sans.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in san_ips)

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_crt_path = out_dir / 'ca.crt'
    server_crt_path = out_dir / 'server.crt'
    server_key_path = out_dir / 'server.key'

    ca_crt_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    server_crt_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    server_key_path.write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    os.chmod(ca_crt_path, 0o644)
    os.chmod(server_crt_path, 0o644)
    # Ephemeral container-only volume shared between init UID 10001 and redis UID 999.
    os.chmod(server_key_path, 0o644)


def _write_acl_file(
    out_dir: Path,
    *,
    publisher_password: str,
    worker_password: str,
    healthcheck_password: str,
    stream_name: str,
) -> None:
    dlq_name = f'{stream_name}.dlq'
    lines = [
        'user default off',
        f'user healthcheck on >{healthcheck_password} ~* -@all +ping',
        f'user publisher on >{publisher_password} -@all +ping (~{stream_name} +xadd) (~{dlq_name} +xadd)',
        (
            f'user worker on >{worker_password} -@all +ping '
            f'(~{stream_name} +xgroup|create +xreadgroup +xack +xautoclaim +xpending) '
            f'(~{dlq_name} +xadd)'
        ),
    ]
    acl_path = out_dir / 'users.acl'
    acl_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    os.chmod(acl_path, 0o644)


def main() -> None:
    parser = argparse.ArgumentParser(description='Generate ephemeral Redis 7 TLS + ACL artifacts.')
    parser.add_argument('--out-dir', default='/tls', help='Output directory for certs and users.acl')
    parser.add_argument('--stream-name', default='gateway.tasks', help='Primary Redis stream name')
    parser.add_argument(
        '--publisher-password',
        default=os.environ.get('REDIS_PUBLISHER_PASSWORD', 'pub_ephemeral_test_pw_123'),
    )
    parser.add_argument(
        '--worker-password',
        default=os.environ.get('REDIS_WORKER_PASSWORD', 'wrk_ephemeral_test_pw_123'),
    )
    parser.add_argument(
        '--healthcheck-password',
        default=os.environ.get('REDIS_HEALTHCHECK_PASSWORD', 'hc_ephemeral_test_pw_123'),
    )
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    _generate_ca_and_server_cert(out_dir, san_dns=['redis-tls', 'redis', 'localhost'], san_ips=['127.0.0.1'])
    _write_acl_file(
        out_dir,
        publisher_password=args.publisher_password,
        worker_password=args.worker_password,
        healthcheck_password=args.healthcheck_password,
        stream_name=args.stream_name,
    )


if __name__ == '__main__':
    main()
