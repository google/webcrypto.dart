// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

part of 'webcrypto.dart';

/// RSASSA-PKCS1-v1_5 private key for signing messages.
///
/// An [RsassaPkcs1V15PrivateKey] instance hold a private RSA key for computing
/// signatures using the RSASSA-PKCS1-v1_5 scheme as specified in [RFC 3447][1].
///
/// An [RsassaPkcs1V15PrivateKey] can be imported from:
///  * [PKCS #8][2] format using [RsassaPkcs1V15PrivateKey.importPkcs8Key], and,
///  * [JWK][3] format using [RsassaPkcs1V15PrivateKey.importJsonWebKey].
///
/// A public-private [KeyPair] consisting of a [RsassaPkcs1V15PublicKey] and a
/// [RsassaPkcs1V15PrivateKey] can be generated using
/// [RsassaPkcs1V15PrivateKey.generateKey].
///
/// {@template RSASSA-PKCS1-v1_5-Example:generate-sign-verify}
/// **Example**
/// {@example /example/webcrypto/rsassa_pkcs1v15/rsassa_pkcs1v15.dart#example}
/// {@endtemplate}
///
/// [1]: https://www.rfc-editor.org/rfc/rfc3447
/// [2]: https://www.rfc-editor.org/rfc/rfc5208
/// [3]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class RsassaPkcs1V15PrivateKey {
  final RsaSsaPkcs1V15PrivateKeyImpl _impl;

  RsassaPkcs1V15PrivateKey._(this._impl); // keep the constructor private.

  factory RsassaPkcs1V15PrivateKey(RsaSsaPkcs1V15PrivateKeyImpl impl) {
    return RsassaPkcs1V15PrivateKey._(impl);
  }

  /// Import RSASSA-PKCS1-v1_5 private key in PKCS #8 format.
  ///
  /// Creates an [RsassaPkcs1V15PrivateKey] from [keyData] given as the DER
  /// encoding of the _PrivateKeyInfo structure_ specified in [RFC 5208][1].
  /// The hash algorithm to be used is specified by [hash].
  ///
  /// {@template RSA-importKey:throws-FormatException-if-KeyData}
  /// Throws [FormatException] if [keyData] is invalid.
  /// {@endtemplate}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/import_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  static Future<RsassaPkcs1V15PrivateKey> importPkcs8Key(
    List<int> keyData,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaSsaPkcs1v15PrivateKey.importPkcs8Key(
      keyData,
      hash._impl,
    );
    return RsassaPkcs1V15PrivateKey._(impl);
  }

  /// Import RSASSA-PKCS1-v1_5 private key in [JSON Web Key][1] format.
  ///
  /// {@template importJsonWebKey:jwk}
  /// The [jwk] should be given as [Map], [String], [List] the same way
  /// [jsonDecode] from `dart:convert` represents decoded JSON values.
  /// The hash algorithm to be used is specified by [hash].
  /// {@endtemplate}
  ///
  /// JSON Web Keys imported using [RsassaPkcs1V15PrivateKey.importJsonWebKey]
  /// must have `"kty": "RSA"`, and the [hash] given must match the hash
  /// algorithm implied by the `"alg"` property of the imported [jwk].
  ///
  /// {@template RSASSA-PKCS1-v1_5-importJsonWebKey:jwk-alg-list}
  /// For importing a JWK with:
  ///  * `"alg": "RS1"` use [Hash.sha1] (**SHA-1 is weak**),
  ///  * `"alg": "RS256"` use [Hash.sha256],
  ///  * `"alg": "RS384"` use [Hash.sha384], and,
  ///  * `"alg": "RS512"` use [Hash.sha512].
  /// {@endtemplate}
  ///
  /// {@template importJsonWebKey:throws-FormatException-if-jwk}
  /// Throws [FormatException] if [jwk] is invalid.
  /// {@endtemplate}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/import_private_json_web_key.dart#example}
  ///
  /// {@template RSA-importJsonWebKey:use-key_ops}
  /// **Warning**, the `"use"` and `"key_ops"` properties from the [jwk],
  /// specifying intended usage for public keys and allowed key operations,
  /// are ignored. If these properties are present they will have no effect.
  /// This is also the case when running on the web, as they will be stripped
  /// before the JWK is passed to the browser.
  /// {@endtemplate}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  static Future<RsassaPkcs1V15PrivateKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    Hash hash,
  ) async {
    _checkRsaPrivateJwk(jwk);
    final impl = await webCryptImpl.rsaSsaPkcs1v15PrivateKey.importJsonWebKey(
      jwk,
      hash._impl,
    );
    return RsassaPkcs1V15PrivateKey._(impl);
  }

  /// Generate an RSASSA-PKCS1-v1_5 public/private key-pair.
  ///
  /// {@template RSA-generateKey:modulusLength-publicExponent-hash}
  /// The [modulusLength], given in bits, determines the size of the RSA key.
  /// A larger key size (higher [modulusLength]) is often consider more secure,
  /// but generally associated with decreased performance. This can be
  /// particularly noticible during key-generation on limited devices CPUs.
  ///
  /// Using a [modulusLength] less than `2048` is often discouraged
  /// (see [NIST SP 800-57 Part 1 Rev 5, section 5.6][nist-sp]). Common key size
  /// include `2048`, `3072` and `4096` for guidance on key-size see
  /// [NIST SP 800-57 Part 1 Rev 5][nist-sp] or [keylength.com][keylength]
  /// for a comparison of various recommendations.
  ///
  /// The [publicExponent] must be given as [BigInt]. Currently, this package
  /// has opted to only support `3` and `65537` as [publicExponent], these are
  /// also the only values [supported by Chrome][chrome-src]. To generate RSA
  /// keys with a different [publicExponent] use a different package for key
  /// generation.
  /// It is common to use `65537` as [publicExponent],
  /// see [Wikipedia on RSA][wikipedia-rsa] for an explanation of
  /// [publicExponent] (and RSA in general).
  ///
  /// The hash algorithm to be used is specified by [hash]. Be ware that
  /// use of [Hash.sha1] is discouraged.
  ///
  /// [chrome-src]: https://chromium.googlesource.com/chromium/src/+/43d62c50b705f88c67b14539e91fd8fd017f70c4/components/webcrypto/algorithms/rsa.cc#286
  /// [keylength]: https://www.keylength.com/en/
  /// [nist-sp]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf
  /// [wikipedia-rsa]: https://en.wikipedia.org/wiki/RSA_(cryptosystem)
  /// {@endtemplate}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/generate_key.dart#example}
  static Future<KeyPair<RsassaPkcs1V15PrivateKey, RsassaPkcs1V15PublicKey>>
  generateKey(int modulusLength, BigInt publicExponent, Hash hash) async {
    _checkRsaModulusLength(modulusLength);
    final (privateKeyImpl, publicKeyImpl) = await webCryptImpl
        .rsaSsaPkcs1v15PrivateKey
        .generateKey(modulusLength, publicExponent, hash._impl);

    final privateKey = RsassaPkcs1V15PrivateKey(privateKeyImpl);
    final publicKey = RsassaPkcs1V15PublicKey(publicKeyImpl);

    return (privateKey: privateKey, publicKey: publicKey);
  }

  /// Sign [data] with this RSASSA-PKCS1-v1_5 private key.
  ///
  /// Returns a signature as a list of raw bytes. This uses the [Hash]
  /// specified when the key was generated or imported.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/sign_bytes.dart#example}
  Future<Uint8List> signBytes(List<int> data) => _impl.signBytes(data);

  /// Sign [data] with this RSASSA-PKCS1-v1_5 private key.
  ///
  /// Returns a signature as a list of raw bytes. This uses the [Hash]
  /// specified when the key was generated or imported.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/sign_stream.dart#example}
  Future<Uint8List> signStream(Stream<List<int>> data) =>
      _impl.signStream(data);

  /// Export this RSASSA-PKCS1-v1_5 private key in PKCS #8 format.
  ///
  /// Returns the DER encoding of the _PrivateKeyInfo structure_ specified in
  /// [RFC 5208][1] as a list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/export_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  Future<Uint8List> exportPkcs8Key() => _impl.exportPkcs8Key();

  /// Export RSASSA-PKCS1-v1_5 private key in [JSON Web Key][1] format.
  ///
  /// {@template exportJsonWebKey:returns}
  /// The output will be given as [Map], [String], [List] the same way
  /// [jsonDecode] from `dart:convert` represents decoded JSON values.
  /// {@endtemplate}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/export_private_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}

/// RSASSA-PKCS1-v1_5 public key for signing messages.
///
/// An [RsassaPkcs1V15PublicKey] instance hold a public RSA key for verification
/// of signatures following the RSASSA-PKCS1-v1_5 scheme as specified
/// in [RFC 3447][1].
///
/// An [RsassaPkcs1V15PublicKey] can be imported from:
///  * [SPKI][2] format using [RsassaPkcs1V15PublicKey.importSpkiKey], and,
///  * [JWK][3] format using [RsassaPkcs1V15PublicKey.importJsonWebKey].
///
/// A public-private [KeyPair] consisting of a [RsassaPkcs1V15PublicKey] and a
/// [RsassaPkcs1V15PrivateKey] can be generated using
/// [RsassaPkcs1V15PrivateKey.generateKey].
///
/// {@macro RSASSA-PKCS1-v1_5-Example:generate-sign-verify}
///
/// [1]: https://www.rfc-editor.org/rfc/rfc3447
/// [2]: https://www.rfc-editor.org/rfc/rfc5280
/// [3]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class RsassaPkcs1V15PublicKey {
  final RsaSsaPkcs1V15PublicKeyImpl _impl;

  RsassaPkcs1V15PublicKey._(this._impl); // keep the constructor private.

  factory RsassaPkcs1V15PublicKey(RsaSsaPkcs1V15PublicKeyImpl impl) {
    return RsassaPkcs1V15PublicKey._(impl);
  }

  /// Import RSASSA-PKCS1-v1_5 public key in SPKI format.
  ///
  /// Creates an [RsassaPkcs1V15PublicKey] from [keyData] given as the DER
  /// encoding of the _SubjectPublicKeyInfo structure_ specified in
  /// [RFC 5280][1]. The hash algorithm to be used is specified by [hash].
  ///
  /// {@macro RSA-importKey:throws-FormatException-if-KeyData}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/import_spki_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5280
  static Future<RsassaPkcs1V15PublicKey> importSpkiKey(
    List<int> keyData,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaSsaPkcs1v15PublicKey.importSpkiKey(
      keyData,
      hash._impl,
    );
    return RsassaPkcs1V15PublicKey._(impl);
  }

  /// Import RSASSA-PKCS1-v1_5 public key in [JSON Web Key][1] format.
  ///
  /// {@macro importJsonWebKey:jwk}
  ///
  /// JSON Web Keys imported using [RsassaPkcs1V15PublicKey.importJsonWebKey]
  /// must have `"kty": "RSA"`, and the [hash] given must match the hash
  /// algorithm implied by the `"alg"` property of the imported [jwk].
  ///
  /// {@macro RSASSA-PKCS1-v1_5-importJsonWebKey:jwk-alg-list}
  ///
  /// {@macro importJsonWebKey:throws-FormatException-if-jwk}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/import_public_json_web_key.dart#example}
  ///
  /// {@macro RSA-importJsonWebKey:use-key_ops}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  static Future<RsassaPkcs1V15PublicKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaSsaPkcs1v15PublicKey.importJsonWebKey(
      jwk,
      hash._impl,
    );
    return RsassaPkcs1V15PublicKey._(impl);
  }

  /// Verify [signature] of [data] using this RSASSA-PKCS1-v1_5 public key.
  ///
  /// Returns `true` if the signature was made the private key matching this
  /// public key. This uses the [Hash] specified when the key was
  /// generated or imported.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/verify_bytes.dart#example}
  Future<bool> verifyBytes(List<int> signature, List<int> data) =>
      _impl.verifyBytes(signature, data);

  /// Verify [signature] of [data] using this RSASSA-PKCS1-v1_5 public key.
  ///
  /// Returns `true` if the signature was made the private key matching this
  /// public key. This uses the [Hash] specified when the key was
  /// generated or imported.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/verify_stream.dart#example}
  Future<bool> verifyStream(List<int> signature, Stream<List<int>> data) =>
      _impl.verifyStream(signature, data);

  /// Export RSASSA-PKCS1-v1_5 public key in SPKI format.
  ///
  /// Returns the DER encoding of the _SubjectPublicKeyInfo structure_ specified
  /// in [RFC 5280][1] as a list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/export_spki_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5280
  Future<Uint8List> exportSpkiKey() => _impl.exportSpkiKey();

  /// Export RSASSA-PKCS1-v1_5 public key in [JSON Web Key][1] format.
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsassa_pkcs1v15/export_public_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}
