import 'dart:typed_data';

import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:dartssh2/src/ssh_message.dart';

/// An OpenSSH certificate (PROTOCOL.certkeys): a public key signed by a
/// certificate authority, with the principals and validity it is good for.
class SSHCertificate {
  static const typeSuffix = '-cert-v01@openssh.com';

  static const userCertificate = 1;
  static const hostCertificate = 2;

  /// Whether [keyType] (a key or host key algorithm name) is a certificate.
  static bool isCertificateType(String keyType) => keyType.endsWith(typeSuffix);

  /// The algorithm name without the certificate suffix, e.g.
  /// `rsa-sha2-512-cert-v01@openssh.com` becomes `rsa-sha2-512`.
  static String plainType(String keyType) => isCertificateType(keyType)
      ? keyType.substring(0, keyType.length - typeSuffix.length)
      : keyType;

  SSHCertificate._({
    required this.keyType,
    required this.nonce,
    required this.publicKey,
    required this.serial,
    required this.certificateType,
    required this.keyId,
    required this.principals,
    required this.validAfter,
    required this.validBefore,
    required this.criticalOptions,
    required this.extensions,
    required this.signatureKey,
    required this.signature,
    required this.signedData,
  });

  /// The certificate's key type, e.g. `ssh-ed25519-cert-v01@openssh.com`.
  final String keyType;
  final Uint8List nonce;

  /// The certified key as a plain public key blob, e.g. `ssh-ed25519`.
  final Uint8List publicKey;
  final int serial;

  /// [userCertificate] or [hostCertificate].
  final int certificateType;
  final String keyId;

  /// Host names (host certificates) or user names it is valid for. Empty
  /// means any.
  final List<String> principals;

  /// Seconds since the epoch. Unsigned on the wire: 0xffffffffffffffff
  /// ("forever") reads as -1 here, see [isValidAt].
  final int validAfter;
  final int validBefore;
  final Map<String, Uint8List> criticalOptions;
  final Map<String, Uint8List> extensions;

  /// The certificate authority's public key blob.
  final Uint8List signatureKey;

  /// The CA's signature blob over [signedData].
  final Uint8List signature;

  /// Everything up to the signature.
  final Uint8List signedData;

  /// Decodes a certificate blob. Throws [FormatException].
  factory SSHCertificate.decode(Uint8List blob) {
    try {
      final reader = SSHMessageReader(blob);
      final keyType = reader.readUtf8();
      if (!isCertificateType(keyType)) {
        throw FormatException('Not a certificate: $keyType');
      }
      final baseType = plainType(keyType);
      final int fieldCount;
      if (baseType == 'ssh-ed25519') {
        fieldCount = 1;
      } else if (baseType == 'ssh-rsa' || baseType.startsWith('ecdsa-sha2-')) {
        fieldCount = 2;
      } else {
        throw FormatException('Unsupported certificate type: $keyType');
      }
      final nonce = reader.readString();
      final keyWriter = SSHMessageWriter()..writeUtf8(baseType);
      for (var i = 0; i < fieldCount; i++) {
        keyWriter.writeString(reader.readString());
      }
      final serial = reader.readUint64();
      final certificateType = reader.readUint32();
      final keyId = reader.readUtf8(allowMalformed: true);
      final principals = _readStrings(reader.readString());
      final validAfter = reader.readUint64();
      final validBefore = reader.readUint64();
      final criticalOptions = _readOptions(reader.readString());
      final extensions = _readOptions(reader.readString());
      reader.readString(); // reserved
      final signatureKey = reader.readString();
      final signature = reader.readString();
      if (!reader.isDone) {
        throw const FormatException('Trailing data after certificate');
      }
      final signedLength = blob.length - 4 - signature.length;
      return SSHCertificate._(
        keyType: keyType,
        nonce: nonce,
        publicKey: keyWriter.takeBytes(),
        serial: serial,
        certificateType: certificateType,
        keyId: keyId,
        principals: principals,
        validAfter: validAfter,
        validBefore: validBefore,
        criticalOptions: criticalOptions,
        extensions: extensions,
        signatureKey: Uint8List.fromList(signatureKey),
        signature: Uint8List.fromList(signature),
        signedData: Uint8List.sublistView(blob, 0, signedLength),
      );
    } on FormatException {
      rethrow;
    } catch (error) {
      throw FormatException('Malformed certificate: $error');
    }
  }

  /// Whether the CA's signature over the certificate is valid. Certificates
  /// signed with SHA-1 RSA (`ssh-rsa`) are refused, as OpenSSH does.
  bool verifySignature() {
    if (isCertificateType(SSHHostKey.getType(signatureKey))) return false;
    if (SSHSignature.getType(signature) == 'ssh-rsa') return false;
    return verifySSHSignature(
      publicKey: signatureKey,
      signature: signature,
      message: signedData,
    );
  }

  /// Whether [time] falls inside the validity window.
  bool isValidAt(DateTime time) {
    final now = time.millisecondsSinceEpoch ~/ 1000;
    // Values past 2^63 (like "forever") read as negative.
    final afterOk = validAfter >= 0 && validAfter <= now;
    final beforeOk = validBefore < 0 || now < validBefore;
    return afterOk && beforeOk;
  }

  static List<String> _readStrings(Uint8List data) {
    final reader = SSHMessageReader(data);
    final strings = <String>[];
    while (!reader.isDone) {
      strings.add(reader.readUtf8(allowMalformed: true));
    }
    return strings;
  }

  static Map<String, Uint8List> _readOptions(Uint8List data) {
    final reader = SSHMessageReader(data);
    final options = <String, Uint8List>{};
    while (!reader.isDone) {
      final name = reader.readUtf8(allowMalformed: true);
      options[name] = reader.readString();
    }
    return options;
  }
}

/// Verifies an SSH [signature] blob on [message] with a plain [publicKey]
/// blob (ssh-ed25519, ssh-rsa or ecdsa-sha2-*). Returns false for a
/// mismatched or unsupported key.
bool verifySSHSignature({
  required Uint8List publicKey,
  required Uint8List signature,
  required Uint8List message,
}) {
  try {
    final keyType = SSHHostKey.getType(publicKey);
    final signatureType = SSHSignature.getType(signature);
    switch (keyType) {
      case SSHEd25519PublicKey.type:
        if (signatureType != SSHEd25519Signature.type) return false;
        return SSHEd25519PublicKey.decode(publicKey).verify(
          message,
          SSHEd25519Signature.decode(signature),
        );
      case SSHRsaPublicKey.type:
        return SSHRsaPublicKey.decode(publicKey).verify(
          message,
          SSHRsaSignature.decode(signature),
        );
      default:
        if (!keyType.startsWith('ecdsa-sha2-') || signatureType != keyType) {
          return false;
        }
        return SSHEcdsaPublicKey.decode(publicKey).verify(
          message,
          SSHEcdsaSignature.decode(signature),
        );
    }
  } catch (_) {
    return false;
  }
}
