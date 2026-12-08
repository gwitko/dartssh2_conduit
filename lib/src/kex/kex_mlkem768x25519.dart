import 'dart:typed_data';

import 'package:dartssh2/src/kex/mlkem768.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pinenacl/tweetnacl.dart';
import 'package:pointycastle/export.dart';

/// `mlkem768x25519-sha256`: ML-KEM-768 combined with X25519, so the session
/// stays safe as long as either one holds (draft-ietf-sshm-mlkem-hybrid-kex,
/// OpenSSH's default since 10.0).
///
/// The client sends its ML-KEM encapsulation key followed by its X25519
/// public key; the server answers with an ML-KEM ciphertext followed by its
/// X25519 public key. The shared secret is SHA-256 over both secrets.
class SSHKexMlKem768X25519 implements SSHKexHybrid {
  SSHKexMlKem768X25519() {
    _mlkem = MlKem768.keyGen(randomBytes(32), randomBytes(32));
    _x25519Private = randomBytes(32);
    final x25519Public = Uint8List(32);
    TweetNaCl.crypto_scalarmult_base(x25519Public, _x25519Private);
    publicKey = Uint8List(MlKem768.encapsulationKeySize + 32)
      ..setAll(0, _mlkem.ek)
      ..setAll(MlKem768.encapsulationKeySize, x25519Public);
  }

  late final MlKem768KeyPair _mlkem;
  late final Uint8List _x25519Private;

  @override
  late final Uint8List publicKey;

  @override
  Uint8List computeSecret(Uint8List serverReply) {
    if (serverReply.length != MlKem768.ciphertextSize + 32) {
      throw ArgumentError(
        'Invalid mlkem768x25519 server reply length: ${serverReply.length}',
      );
    }
    final ciphertext = serverReply.sublist(0, MlKem768.ciphertextSize);
    final serverX25519 = serverReply.sublist(MlKem768.ciphertextSize);

    final pqSecret = MlKem768.decaps(_mlkem.dk, ciphertext);
    final classicalSecret = Uint8List(32);
    TweetNaCl.crypto_scalarmult(classicalSecret, _x25519Private, serverX25519);
    if (classicalSecret.every((b) => b == 0)) {
      throw ArgumentError('Invalid X25519 public key from server');
    }

    final digest = SHA256Digest()
      ..update(pqSecret, 0, pqSecret.length)
      ..update(classicalSecret, 0, classicalSecret.length);
    final secret = Uint8List(digest.digestSize);
    digest.doFinal(secret, 0);
    return secret;
  }
}
