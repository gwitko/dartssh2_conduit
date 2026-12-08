import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:test/test.dart';

// Made with ssh-keygen: an ed25519 CA and an RSA CA (rsa-sha2-512 signatures).
const caKey =
    'AAAAC3NzaC1lZDI1NTE5AAAAIEbmCdB1xqezfQlGxsS5FeQYUM9nYI7E5MAfoB3vmG1M';
const rsaCaKey =
    'AAAAB3NzaC1yc2EAAAADAQABAAABAQDOg/ZdUC8yNYre0MzmasLRtEWIAB31hEu5DjbNFxDjoL3kIUWwrHOe5tYwGtwhUevtEhMVHwLK1NgBKCWBPQHwcEE1dYPA72zyVhAa9d58rHZ6weGIopNZKkNvahmU7/RnYc42sP3JJ4chuoQB46i/0uhAjPAmBQUAGJEI+ePAZYWcVNfcG1vHdvSLnT9nhB7vBIc3PYwUm6m8uiz5yui94w3hga+4uMOusrigKrlT5GAkX2EteUXH1SWmSYizPjghFRPNlyjuVmFGQcasd0ik+ObwxfUSsJJWIaETX3RFFBDrvlYfrru9Pv+CErK6JY2GxoUGUMnRY4hRbwVPoB0B';
// ed25519 host key, principals localhost,test.example, valid forever.
const edCert =
    'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIMlec0N/5DVko6Kujac7vu8Mx0C7kV7k4Nr/PXlt7LKHAAAAIGGJESy+awKtyklIidn+tcRnvb/mq8uAdPm+cDc4N8xWAAAAAAAAAAAAAAACAAAAB2hvc3QtZWQAAAAdAAAACWxvY2FsaG9zdAAAAAx0ZXN0LmV4YW1wbGUAAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBG5gnQdcans30JRsbEuRXkGFDPZ2COxOTAH6Ad75htTAAAAFMAAAALc3NoLWVkMjU1MTkAAABAO+zKzm9mGimZDpd357CPTfc3ydQcQVdM2PMjw55T757sN+P+ZvoGuzT4UOdZ0GUa+vks72zCV4bMxHDhWvE7AA==';
const edKey =
    'AAAAC3NzaC1lZDI1NTE5AAAAIGGJESy+awKtyklIidn+tcRnvb/mq8uAdPm+cDc4N8xW';
// ecdsa-p256 host key signed by the RSA CA, valid 2020-01-01..2030-01-01.
const ecCert =
    'AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgSFvDfqAddQq9/iRoV1dMH2A/OyuMQVMfmVBqEE2tWlsAAAAIbmlzdHAyNTYAAABBBARzAL4/1ZMP8uCfDO4/65uIMaZ2zWq7tCPZKIC6LQiL3in9vjHTTdtkNMuif5slzcSuk2JMAYxBQPvnBQgt0T4AAAAAAAAAAAAAAAIAAAAHaG9zdC1lYwAAAA0AAAAJbG9jYWxob3N0AAAAAF4L0vAAAAAAcNvKcAAAAAAAAAAAAAAAAAAAARcAAAAHc3NoLXJzYQAAAAMBAAEAAAEBAM6D9l1QLzI1it7QzOZqwtG0RYgAHfWES7kONs0XEOOgveQhRbCsc57m1jAa3CFR6+0SExUfAsrU2AEoJYE9AfBwQTV1g8DvbPJWEBr13nysdnrB4Yiik1kqQ29qGZTv9Gdhzjaw/cknhyG6hAHjqL/S6ECM8CYFBQAYkQj548BlhZxU19wbW8d29IudP2eEHu8Ehzc9jBSbqby6LPnK6L3jDeGBr7i4w66yuKAquVPkYCRfYS15RcfVJaZJiLM+OCEVE82XKO5WYUZBxqx3SKT45vDF9RKwklYhoRNfdEUUEOu+Vh+uu70+/4ISsroljYbGhQZQydFjiFFvBU+gHQEAAAEUAAAADHJzYS1zaGEyLTUxMgAAAQDH2LMl0nYHlSfQS/xUS3JLfwjOUZ8HmlknA5Nv51TobXcBVJvi5wnqezsnKNacH6cX0xcD5bN2vhYq/NOOTf1vXedCVUbUO7UjsuL1CXntPfeb8Z012trWfKUYy7xuuIjgKfSywbkDcub/VQmQBKuSuzGagX8fQPxIgjfqQXm0avAk789YQd7TqMkTxX3b5XIVsahh1SXhd4JI4mBfBNmHdYRNoajX5LWCrF+tdRo0/0+tU+nbf5ucMZXuCyrJlBMW0zMVGJlqYYQ4xbi3ZewQrdieN+UXE4IGEpq/aBXC53+DTGHNR0U84wBtWfBrAzqm+MvXUL2Pvreslzt7q+jE';
// rsa host key signed by the ed25519 CA.
const rsaCert =
    'AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgobtDenVPsdJoJQAYkh+1X8qvZx7NqODktS3SVb9pfHAAAAADAQABAAABAQCjquRCuwArP/FPbbFyek2Vfg+6BvMXR1gJrWCq/Wev0R6pN/Ugm/HJXbAuLPY/LGHM1AzyG24cfMcsIAcWllM+OllZTL7szarbpmEHa5auVOGt/nlCSkcfYaMNqtPRz1N8LwiwNrS8v0AmS1qkcPq9ToGqWlBoiUZRVi6dyFsJbP7vPbQuvbuzTEbtRIf5888VaQ8KUCC7dfpr8mmUsDHc19hKyD6DZQSxIB0sJfdRiogIocVZCN+14aLeeoQFQYXmmjfiIqbqWK0DuqgvpFOAl5f11Fo9taepeTDSxlMdOmFqx6vpC9WjyVc94hlRHSr5m8j0eHqCkUgF/wwjG3VNAAAAAAAAAAAAAAACAAAACGhvc3QtcnNhAAAADQAAAAlsb2NhbGhvc3QAAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBG5gnQdcans30JRsbEuRXkGFDPZ2COxOTAH6Ad75htTAAAAFMAAAALc3NoLWVkMjU1MTkAAABA6IyPVzslIfXMVKCRYnsDy24rW6TptzQxhFMoL3/SS7sEbl9ZzwMBhvfhQDKBN5ypbhv1Qry1t0Hq0XPF3O2OBw==';

Uint8List _b64(String value) => base64.decode(value);

void main() {
  test('decodes an ed25519 host certificate', () {
    final cert = SSHCertificate.decode(_b64(edCert));
    expect(cert.keyType, 'ssh-ed25519-cert-v01@openssh.com');
    expect(cert.certificateType, SSHCertificate.hostCertificate);
    expect(cert.keyId, 'host-ed');
    expect(cert.principals, ['localhost', 'test.example']);
    expect(cert.publicKey, _b64(edKey));
    expect(cert.signatureKey, _b64(caKey));
    expect(cert.isValidAt(DateTime.now()), isTrue);
    expect(cert.verifySignature(), isTrue);
  });

  test('checks the validity window', () {
    final cert = SSHCertificate.decode(_b64(ecCert));
    expect(cert.signatureKey, _b64(rsaCaKey));
    expect(cert.isValidAt(DateTime.utc(2025)), isTrue);
    expect(cert.isValidAt(DateTime.utc(2019)), isFalse);
    expect(cert.isValidAt(DateTime.utc(2031)), isFalse);
    expect(cert.verifySignature(), isTrue);
  });

  test('rsa host key under an ed25519 CA', () {
    final cert = SSHCertificate.decode(_b64(rsaCert));
    expect(SSHHostKey.getType(cert.publicKey), 'ssh-rsa');
    expect(cert.principals, ['localhost']);
    expect(cert.verifySignature(), isTrue);
  });

  test('a tampered certificate fails verification', () {
    final blob = _b64(edCert);
    // Flip a byte inside the key id.
    final index = latin1.decode(blob).indexOf('host-ed');
    blob[index] ^= 1;
    expect(SSHCertificate.decode(blob).verifySignature(), isFalse);
  });

  test('plainType strips the certificate suffix', () {
    expect(
      SSHCertificate.plainType('rsa-sha2-512-cert-v01@openssh.com'),
      'rsa-sha2-512',
    );
    expect(SSHCertificate.plainType('ssh-ed25519'), 'ssh-ed25519');
    expect(SSHHostkeyType.ed25519Cert.isCertificate, isTrue);
    expect(SSHHostkeyType.ed25519.isCertificate, isFalse);
  });

  test('rejects a plain key and garbage', () {
    expect(() => SSHCertificate.decode(_b64(edKey)), throwsFormatException);
    expect(
      () => SSHCertificate.decode(Uint8List.fromList([0, 0, 0, 9, 1])),
      throwsFormatException,
    );
  });
}
