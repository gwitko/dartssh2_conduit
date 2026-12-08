import 'dart:typed_data';

import 'package:pointycastle/export.dart';

class MlKem768KeyPair {
  MlKem768KeyPair(this.ek, this.dk);

  /// Encapsulation (public) key, [MlKem768.encapsulationKeySize] bytes.
  final Uint8List ek;

  /// Decapsulation (private) key, [MlKem768.decapsulationKeySize] bytes.
  final Uint8List dk;
}

class MlKem768Encapsulation {
  MlKem768Encapsulation(this.key, this.ciphertext);

  /// The 32-byte shared secret.
  final Uint8List key;

  final Uint8List ciphertext;
}

/// ML-KEM-768 (FIPS 203), the post-quantum half of the
/// `mlkem768x25519-sha256` hybrid key exchange.
///
/// A straightforward transcription of the FIPS 203 algorithms, without
/// Montgomery or Barrett tricks: polynomial coefficients are plain ints in
/// `[0, q)`. Speed is irrelevant here: one key exchange does a handful of
/// NTTs on 256-element polynomials.
class MlKem768 {
  MlKem768._();

  static const int encapsulationKeySize = 384 * _k + 32; // 1184
  static const int decapsulationKeySize = 768 * _k + 96; // 2400
  static const int ciphertextSize = 32 * (_du * _k + _dv); // 1088
  static const int sharedSecretSize = 32;

  static const int _n = 256;
  static const int _q = 3329;
  static const int _k = 3;
  static const int _eta1 = 2;
  static const int _eta2 = 2;
  static const int _du = 10;
  static const int _dv = 4;

  /// ML-KEM.KeyGen_internal (Algorithm 16) from the 32-byte seeds [d] and
  /// [z].
  static MlKem768KeyPair keyGen(Uint8List d, Uint8List z) {
    _checkLength(d, 32, 'd');
    _checkLength(z, 32, 'z');
    final pke = _pkeKeyGen(d);
    final ek = pke[0];
    final dkPke = pke[1];
    final dk = Uint8List(decapsulationKeySize)
      ..setAll(0, dkPke)
      ..setAll(384 * _k, ek)
      ..setAll(768 * _k + 32, _h(ek))
      ..setAll(768 * _k + 64, z);
    return MlKem768KeyPair(ek, dk);
  }

  /// ML-KEM.Encaps_internal (Algorithm 17) with the 32-byte randomness [m].
  static MlKem768Encapsulation encaps(
    Uint8List ek,
    Uint8List m,
  ) {
    _checkLength(ek, encapsulationKeySize, 'ek');
    _checkLength(m, 32, 'm');
    // Modulus check (FIPS 203, 7.2).
    final t = _decodeVector(ek, 12);
    if (!_bytesEqual(_encodeVector(t, 12), ek.sublist(0, 384 * _k))) {
      throw ArgumentError('ML-KEM encapsulation key is not canonical');
    }
    final g = _g(_concat([m, _h(ek)]));
    final c = _pkeEncrypt(ek, m, g.sublist(32));
    return MlKem768Encapsulation(g.sublist(0, 32), c);
  }

  /// ML-KEM.Decaps_internal (Algorithm 18). Never fails on a malformed
  /// ciphertext of the right length: implicit rejection returns a
  /// pseudorandom key instead, which makes the key exchange fail later.
  static Uint8List decaps(Uint8List dk, Uint8List c) {
    _checkLength(dk, decapsulationKeySize, 'dk');
    _checkLength(c, ciphertextSize, 'ciphertext');
    final dkPke = dk.sublist(0, 384 * _k);
    final ek = dk.sublist(384 * _k, 768 * _k + 32);
    final h = dk.sublist(768 * _k + 32, 768 * _k + 64);
    final z = dk.sublist(768 * _k + 64);

    final mPrime = _pkeDecrypt(dkPke, c);
    final g = _g(_concat([mPrime, h]));
    final kPrime = g.sublist(0, 32);
    final kBar = _shake256(_concat([z, c]), 32);
    final cPrime = _pkeEncrypt(ek, mPrime, g.sublist(32));
    return _bytesEqual(c, cPrime) ? kPrime : kBar;
  }

  // K-PKE (Algorithms 13-15).

  /// Returns `[ek, dkPke]`.
  static List<Uint8List> _pkeKeyGen(Uint8List d) {
    final g = _g(_concat([
      d,
      Uint8List.fromList([_k])
    ]));
    final rho = g.sublist(0, 32);
    final sigma = g.sublist(32);
    final a = _matrix(rho);
    var nonce = 0;
    final s =
        List.generate(_k, (_) => _cbd(_prf(sigma, nonce++, _eta1), _eta1));
    final e =
        List.generate(_k, (_) => _cbd(_prf(sigma, nonce++, _eta1), _eta1));
    s.forEach(_ntt);
    e.forEach(_ntt);
    final t = List.generate(_k, (i) {
      final acc = Int32List(_n);
      for (var j = 0; j < _k; j++) {
        _addInPlace(acc, _multiplyNtts(a[i][j], s[j]));
      }
      _addInPlace(acc, e[i]);
      return acc;
    });
    final ek = _concat([_encodeVector(t, 12), rho]);
    return [ek, _encodeVector(s, 12)];
  }

  static Uint8List _pkeEncrypt(Uint8List ek, Uint8List m, Uint8List r) {
    final t = _decodeVector(ek, 12);
    final rho = ek.sublist(384 * _k);
    final a = _matrix(rho);
    var nonce = 0;
    final y = List.generate(_k, (_) => _cbd(_prf(r, nonce++, _eta1), _eta1));
    final e1 = List.generate(_k, (_) => _cbd(_prf(r, nonce++, _eta2), _eta2));
    final e2 = _cbd(_prf(r, nonce, _eta2), _eta2);
    y.forEach(_ntt);

    final u = List.generate(_k, (i) {
      final acc = Int32List(_n);
      for (var j = 0; j < _k; j++) {
        _addInPlace(acc, _multiplyNtts(a[j][i], y[j]));
      }
      _nttInverse(acc);
      _addInPlace(acc, e1[i]);
      return acc;
    });

    final v = Int32List(_n);
    for (var j = 0; j < _k; j++) {
      _addInPlace(v, _multiplyNtts(t[j], y[j]));
    }
    _nttInverse(v);
    _addInPlace(v, e2);
    _addInPlace(v, _decompress(_byteDecode(m, 1), 1));

    return _concat([
      for (final p in u) _byteEncode(_compress(p, _du), _du),
      _byteEncode(_compress(v, _dv), _dv),
    ]);
  }

  static Uint8List _pkeDecrypt(Uint8List dkPke, Uint8List c) {
    const uBytes = 32 * _du;
    final u = List.generate(
      _k,
      (i) => _decompress(
        _byteDecode(c.sublist(i * uBytes, (i + 1) * uBytes), _du),
        _du,
      ),
    );
    final v = _decompress(_byteDecode(c.sublist(_k * uBytes), _dv), _dv);
    final s = _decodeVector(dkPke, 12);

    final w = Int32List(_n);
    for (var i = 0; i < _k; i++) {
      _ntt(u[i]);
      _addInPlace(w, _multiplyNtts(s[i], u[i]));
    }
    _nttInverse(w);
    for (var i = 0; i < _n; i++) {
      w[i] = (v[i] - w[i]) % _q;
    }
    return _byteEncode(_compress(w, 1), 1);
  }

  // Sampling (Algorithms 7 and 8).

  /// Â in the NTT domain: Â[i][j] = SampleNTT(rho || j || i).
  static List<List<Int32List>> _matrix(Uint8List rho) {
    return List.generate(
      _k,
      (i) => List.generate(
        _k,
        (j) => _sampleNtt(_concat([
          rho,
          Uint8List.fromList([j, i])
        ])),
      ),
    );
  }

  static Int32List _sampleNtt(Uint8List seed) {
    final xof = SHAKEDigest(128)..update(seed, 0, seed.length);
    final block = Uint8List(168);
    final a = Int32List(_n);
    var j = 0;
    while (j < _n) {
      xof.doOutput(block, 0, block.length);
      for (var i = 0; i + 3 <= block.length && j < _n; i += 3) {
        final d1 = block[i] | ((block[i + 1] & 0x0f) << 8);
        final d2 = (block[i + 1] >> 4) | (block[i + 2] << 4);
        if (d1 < _q) a[j++] = d1;
        if (d2 < _q && j < _n) a[j++] = d2;
      }
    }
    return a;
  }

  static Int32List _cbd(Uint8List bytes, int eta) {
    int bit(int index) => (bytes[index >> 3] >> (index & 7)) & 1;
    final f = Int32List(_n);
    for (var i = 0; i < _n; i++) {
      var x = 0;
      var y = 0;
      for (var j = 0; j < eta; j++) {
        x += bit(2 * i * eta + j);
        y += bit(2 * i * eta + eta + j);
      }
      f[i] = (x - y) % _q;
    }
    return f;
  }

  // NTT (Algorithms 9-12).

  static final Int32List _zetas = _powers((i) => _bitRev7(i));
  static final Int32List _gammas = _powers((i) => 2 * _bitRev7(i) + 1);

  static Int32List _powers(int Function(int) exponent) {
    return Int32List.fromList([
      for (var i = 0; i < 128; i++) _pow(17, exponent(i)),
    ]);
  }

  static int _pow(int base, int exp) {
    var result = 1;
    for (var i = 0; i < exp; i++) {
      result = result * base % _q;
    }
    return result;
  }

  static int _bitRev7(int i) {
    var r = 0;
    for (var b = 0; b < 7; b++) {
      r |= ((i >> b) & 1) << (6 - b);
    }
    return r;
  }

  static void _ntt(Int32List f) {
    var i = 1;
    for (var len = 128; len >= 2; len >>= 1) {
      for (var start = 0; start < _n; start += 2 * len) {
        final zeta = _zetas[i++];
        for (var j = start; j < start + len; j++) {
          final t = zeta * f[j + len] % _q;
          f[j + len] = (f[j] - t) % _q;
          f[j] = (f[j] + t) % _q;
        }
      }
    }
  }

  static void _nttInverse(Int32List f) {
    var i = 127;
    for (var len = 2; len <= 128; len <<= 1) {
      for (var start = 0; start < _n; start += 2 * len) {
        final zeta = _zetas[i--];
        for (var j = start; j < start + len; j++) {
          final t = f[j];
          f[j] = (t + f[j + len]) % _q;
          f[j + len] = zeta * (f[j + len] - t) % _q;
        }
      }
    }
    for (var j = 0; j < _n; j++) {
      f[j] = f[j] * 3303 % _q;
    }
  }

  static Int32List _multiplyNtts(Int32List f, Int32List g) {
    final h = Int32List(_n);
    for (var i = 0; i < 128; i++) {
      final a0 = f[2 * i], a1 = f[2 * i + 1];
      final b0 = g[2 * i], b1 = g[2 * i + 1];
      h[2 * i] = (a0 * b0 + a1 * b1 % _q * _gammas[i]) % _q;
      h[2 * i + 1] = (a0 * b1 + a1 * b0) % _q;
    }
    return h;
  }

  static void _addInPlace(Int32List acc, Int32List f) {
    for (var i = 0; i < _n; i++) {
      acc[i] = (acc[i] + f[i]) % _q;
    }
  }

  // Encoding and compression (Algorithms 5 and 6, section 4.2.1).

  static Int32List _compress(Int32List f, int d) {
    final mask = (1 << d) - 1;
    return Int32List.fromList([
      for (final x in f) (((x << d) + (_q >> 1)) ~/ _q) & mask,
    ]);
  }

  static Int32List _decompress(Int32List f, int d) {
    return Int32List.fromList([
      for (final y in f) (y * _q + (1 << (d - 1))) >> d,
    ]);
  }

  static Uint8List _byteEncode(Int32List f, int d) {
    final out = Uint8List(32 * d);
    var bitIndex = 0;
    for (final value in f) {
      for (var j = 0; j < d; j++) {
        out[bitIndex >> 3] |= ((value >> j) & 1) << (bitIndex & 7);
        bitIndex++;
      }
    }
    return out;
  }

  static Int32List _byteDecode(Uint8List bytes, int d) {
    final f = Int32List(_n);
    var bitIndex = 0;
    for (var i = 0; i < _n; i++) {
      var value = 0;
      for (var j = 0; j < d; j++) {
        value |= ((bytes[bitIndex >> 3] >> (bitIndex & 7)) & 1) << j;
        bitIndex++;
      }
      f[i] = d == 12 ? value % _q : value;
    }
    return f;
  }

  static Uint8List _encodeVector(List<Int32List> v, int d) {
    return _concat([for (final p in v) _byteEncode(p, d)]);
  }

  static List<Int32List> _decodeVector(Uint8List bytes, int d) {
    final size = 32 * d;
    return List.generate(
      _k,
      (i) => _byteDecode(bytes.sublist(i * size, (i + 1) * size), d),
    );
  }

  // Hash functions (section 4.1).

  static Uint8List _g(Uint8List input) => SHA3Digest(512).process(input);

  static Uint8List _h(Uint8List input) => SHA3Digest(256).process(input);

  static Uint8List _prf(Uint8List seed, int nonce, int eta) {
    return _shake256(
        _concat([
          seed,
          Uint8List.fromList([nonce])
        ]),
        64 * eta);
  }

  static Uint8List _shake256(Uint8List input, int length) {
    final out = Uint8List(length);
    SHAKEDigest(256)
      ..update(input, 0, input.length)
      ..doOutput(out, 0, length);
    return out;
  }

  // Helpers.

  static Uint8List _concat(List<Uint8List> parts) {
    final builder = BytesBuilder(copy: false);
    parts.forEach(builder.add);
    return builder.takeBytes();
  }

  /// Compares in time independent of where the inputs differ.
  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  static void _checkLength(Uint8List bytes, int length, String name) {
    if (bytes.length != length) {
      throw ArgumentError('$name must be $length bytes, got ${bytes.length}');
    }
  }
}
