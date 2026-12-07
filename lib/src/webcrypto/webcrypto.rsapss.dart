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

/// RSASSA-PSS private key for signing messages.
///
/// An [RsaPssPrivateKey] instance holds a private RSA key for computing
/// signatures using the RSASSA-PSS scheme as specified in [RFC 3447][1].
///
/// An [RsaPssPrivateKey] can be imported from:
///  * [PKCS #8][2] format using [RsaPssPrivateKey.importPkcs8Key], and,
///  * [JWK][3] format using [RsaPssPrivateKey.importJsonWebKey].
///
/// A public-private [KeyPair] consisting of a [RsaPssPublicKey] and a
/// [RsaPssPrivateKey] can be generated using [RsaPssPrivateKey.generateKey].
///
/// {@template RSASSA-PSS-Example:generate-sign-verify}
/// **Example**
/// {@example /example/webcrypto/rsa_pss/rsa_pss.dart#example}
/// {@endtemplate}
///
/// [1]: https://www.rfc-editor.org/rfc/rfc3447
/// [2]: https://www.rfc-editor.org/rfc/rfc5208
/// [3]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class RsaPssPrivateKey {
  final RsaPssPrivateKeyImpl _impl;

  RsaPssPrivateKey._(this._impl); // keep the constructor private.

  factory RsaPssPrivateKey(RsaPssPrivateKeyImpl impl) {
    return RsaPssPrivateKey._(impl);
  }

  /// Import RSASSA-PSS private key in PKCS #8 format.
  ///
  /// Creates an [RsaPssPrivateKey] from [keyData] given as the DER
  /// encoding of the _PrivateKeyInfo structure_ specified in [RFC 5208][1].
  /// The hash algorithm to be used is specified by [hash].
  ///
  /// {@macro RSA-importKey:throws-FormatException-if-KeyData}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/import_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  static Future<RsaPssPrivateKey> importPkcs8Key(
    List<int> keyData,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaPssPrivateKey.importPkcs8Key(
      keyData,
      hash._impl,
    );
    return RsaPssPrivateKey._(impl);
  }

  /// Import RSASSA-PSS private key in [JSON Web Key][1] format.
  ///
  /// {@macro importJsonWebKey:jwk}
  ///
  /// JSON Web Keys imported using [RsaPssPrivateKey.importJsonWebKey]
  /// must have `"kty": "RSA"`, and the [hash] given must match the hash
  /// algorithm implied by the `"alg"` property of the imported [jwk].
  ///
  /// {@template RSASSA-PSS-importJsonWebKey:jwk-alg-list}
  /// For importing a JWK with:
  ///  * `"alg": "PS1"` use [Hash.sha1] (**SHA-1 is weak**),
  ///  * `"alg": "PS256"` use [Hash.sha256],
  ///  * `"alg": "PS384"` use [Hash.sha384], and,
  ///  * `"alg": "PS512"` use [Hash.sha512].
  /// {@endtemplate}
  ///
  /// {@macro importJsonWebKey:throws-FormatException-if-jwk}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/import_private_json_web_key.dart#example}
  ///
  /// {@macro RSA-importJsonWebKey:use-key_ops}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  static Future<RsaPssPrivateKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    Hash hash,
  ) async {
    _checkRsaPrivateJwk(jwk);
    final impl = await webCryptImpl.rsaPssPrivateKey.importJsonWebKey(
      jwk,
      hash._impl,
    );
    return RsaPssPrivateKey._(impl);
  }

  /// Generate an RSASSA-PSS public/private key-pair.
  ///
  /// {@macro RSA-generateKey:modulusLength-publicExponent-hash}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/generate_key.dart#example}
  static Future<KeyPair<RsaPssPrivateKey, RsaPssPublicKey>> generateKey(
    int modulusLength,
    BigInt publicExponent,
    Hash hash,
  ) async {
    _checkRsaModulusLength(modulusLength);
    final (privateKeyImpl, publicKeyImpl) = await webCryptImpl.rsaPssPrivateKey
        .generateKey(modulusLength, publicExponent, hash._impl);

    final privateKey = RsaPssPrivateKey(privateKeyImpl);
    final publicKey = RsaPssPublicKey(publicKeyImpl);

    return (privateKey: privateKey, publicKey: publicKey);
  }

  /// Sign [data] with this RSASSA-PSS private key.
  ///
  /// Returns a signature as a list of raw bytes. This uses the [Hash]
  /// specified when the key was generated or imported. The length of the
  /// salt is specified in bytes using [saltLength].
  ///
  /// If the [saltLength] is zero the signature is deterministic.
  /// The [saltLength] is typically zero or length of the [Hash], for a
  /// discussion of appropriate values for [saltLength] see
  /// [RFC 3447 Section 9.1, Notes 4][1].
  ///
  /// When running in Safari/WebKit on Mac the [saltLength] is restricted to
  /// `0 <= saltLength <= hashLength` as the underlying cryptography libraries
  /// follow [FIPS 186-4, Section 5.5, Step (e)][2].
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/sign_bytes.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc3447#section-9.1
  /// [2]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf
  ///
  // Notes on saltLength for maintainers:
  // Source code for WebKit on Mac uses CommonCrypto:
  //   https://trac.webkit.org/browser/webkit/trunk/Source/WebCore/crypto/mac/CryptoAlgorithmRSA_PSSMac.cpp?rev=238754#L56
  // And CommonCrypto calls into corecrypto:
  //   https://opensource.apple.com/source/CommonCrypto/CommonCrypto-60165.120.1/lib/CommonRSACryptor.c.auto.html
  // which references FIPS 186-4, Section 5.5, Step (e):
  //   https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf
  // limiting saltLength to 0 <= saltLength <= hashLength
  // Note: saltLength and hashLength is given in bytes.
  // Hence: hashLength = 256 / 8 is hash is sha256.
  //
  // It's unclear if a saltLength greater than hashLength has any practical
  // uses, we'd probably have to digg further into the literature to find source
  // we can quote. Most likely saltLength > hashLength is so obviously pointless
  // that nobody every considered proving or saying anything about it.
  // Which makes it hard for us to say that it's not useful.
  //
  // Note: Web Cryptography specification references RFC 3447, not FIPS 186-4.
  Future<Uint8List> signBytes(List<int> data, int saltLength) async =>
      await _impl.signBytes(data, saltLength);

  /// Sign [data] with this RSASSA-PSS private key.
  ///
  /// Returns a signature as a list of raw bytes. This uses the [Hash]
  /// specified when the key was generated or imported. The length of the
  /// salt is specified in bytes using [saltLength].
  ///
  /// If the [saltLength] is zero the signature is deterministic.
  /// The [saltLength] is typically zero or length of the [Hash], for a
  /// discussion of appropriate values for [saltLength] see
  /// [RFC 3447 Section 9.1, Notes 4][1].
  ///
  /// When running in Safari/WebKit on Mac the [saltLength] is restricted to
  /// `0 <= saltLength <= hashLength` as the underlying cryptography libraries
  /// follow [FIPS 186-4, Section 5.5, Step (e)][2].
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/sign_stream.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc3447#section-9.1
  /// [2]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf
  Future<Uint8List> signStream(Stream<List<int>> data, int saltLength) async =>
      await _impl.signStream(data, saltLength);

  /// Export this RSASSA-PSS private key in PKCS #8 format.
  ///
  /// Returns the DER encoding of the _PrivateKeyInfo structure_ specified in
  /// [RFC 5208][1] as a list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/export_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  Future<Uint8List> exportPkcs8Key() => _impl.exportPkcs8Key();

  /// Export RSASSA-PSS private key in [JSON Web Key][1] format.
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/export_private_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}

/// RSASSA-PSS public key for verifying signatures.
///
/// An [RsaPssPublicKey] instance holds a public RSA key for verification of
/// signatures using the RSASSA-PSS scheme as specified in [RFC 3447][1].
///
/// An [RsaPssPublicKey] can be imported from:
///  * [SPKI][2] format using [RsaPssPublicKey.importSpkiKey], and,
///  * [JWK][3] format using [RsaPssPublicKey.importJsonWebKey].
///
/// A public-private [KeyPair] consisting of a [RsaPssPublicKey] and a
/// [RsaPssPrivateKey] can be generated using [RsaPssPrivateKey.generateKey].
///
/// {@macro RSASSA-PSS-Example:generate-sign-verify}
///
/// [1]: https://www.rfc-editor.org/rfc/rfc3447
/// [2]: https://www.rfc-editor.org/rfc/rfc5280
/// [3]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class RsaPssPublicKey {
  final RsaPssPublicKeyImpl _impl;

  RsaPssPublicKey._(this._impl); // keep the constructor private.

  factory RsaPssPublicKey(RsaPssPublicKeyImpl impl) {
    return RsaPssPublicKey._(impl);
  }

  /// Import RSASSA-PSS public key in SPKI format.
  ///
  /// Creates an [RsaPssPublicKey] from [keyData] given as the DER
  /// encoding of the _SubjectPublicKeyInfo structure_ specified in
  /// [RFC 5280][1]. The hash algorithm to be used is specified by [hash].
  ///
  /// {@macro RSA-importKey:throws-FormatException-if-KeyData}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/import_spki_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5280
  static Future<RsaPssPublicKey> importSpkiKey(
    List<int> keyData,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaPssPublicKey.importSpkiKey(
      keyData,
      hash._impl,
    );
    return RsaPssPublicKey._(impl);
  }

  /// Import RSASSA-PSS public key in [JSON Web Key][1] format.
  ///
  /// {@macro importJsonWebKey:jwk}
  ///
  /// JSON Web Keys imported using [RsaPssPublicKey.importJsonWebKey]
  /// must have `"kty": "RSA"`, and the [hash] given must match the hash
  /// algorithm implied by the `"alg"` property of the imported [jwk].
  ///
  /// {@macro RSASSA-PSS-importJsonWebKey:jwk-alg-list}
  ///
  /// {@macro importJsonWebKey:throws-FormatException-if-jwk}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/import_public_json_web_key.dart#example}
  ///
  /// {@macro RSA-importJsonWebKey:use-key_ops}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  static Future<RsaPssPublicKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaPssPublicKey.importJsonWebKey(
      jwk,
      hash._impl,
    );
    return RsaPssPublicKey._(impl);
  }

  /// Verify [signature] of [data] using this RSASSA-PSS public key.
  ///
  /// Returns `true` if the signature was made the private key matching this
  /// public key. This uses the [Hash] specified when the key was
  /// generated or imported. The length of the salt is specified in bytes
  /// using [saltLength].
  ///
  /// For limitations on [saltLength] see [RsaPssPrivateKey.signBytes].
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/verify_bytes.dart#example}
  Future<bool> verifyBytes(
    List<int> signature,
    List<int> data,
    int saltLength,
  ) async => await _impl.verifyBytes(signature, data, saltLength);

  /// Verify [signature] of [data] using this RSASSA-PSS public key.
  ///
  /// Returns `true` if the signature was made the private key matching this
  /// public key. This uses the [Hash] specified when the key was
  /// generated or imported. The length of the salt is specified in bytes
  /// using [saltLength].
  ///
  /// For limitations on [saltLength] see [RsaPssPrivateKey.signBytes].
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/verify_stream.dart#example}
  Future<bool> verifyStream(
    List<int> signature,
    Stream<List<int>> data,
    int saltLength,
  ) async => await _impl.verifyStream(signature, data, saltLength);

  /// Export RSASSA-PSS public key in SPKI format.
  ///
  /// Returns the DER encoding of the _SubjectPublicKeyInfo structure_ specified
  /// in [RFC 5280][1] as a list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/export_spki_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5280
  Future<Uint8List> exportSpkiKey() => _impl.exportSpkiKey();

  /// Export RSASSA-PSS public key in [JSON Web Key][1] format.
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_pss/export_public_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}
