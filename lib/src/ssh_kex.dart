import 'dart:typed_data';

/// Interface for a class that implements key exchange logic.
abstract class SSHKex {}

/// Interface for a class that implements ECDH key exchange.
abstract class SSHKexECDH implements SSHKex {
  /// Public key computed from the private key.
  Uint8List get publicKey;

  BigInt computeSecret(Uint8List remotePublicKey);
}

/// Interface for a hybrid (post-quantum + classical) key exchange. Its shared
/// secret is a hash output, encoded as an SSH string rather than an mpint.
abstract class SSHKexHybrid implements SSHKex {
  /// The client's message to the server (C_INIT).
  Uint8List get publicKey;

  /// The shared secret K from the server's reply (S_REPLY).
  Uint8List computeSecret(Uint8List serverReply);
}
