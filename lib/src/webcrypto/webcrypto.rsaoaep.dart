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

Map<String, dynamic> _normalizeLegacyRsaOaepJwkAlg(
  Map<String, dynamic> jwk,
  Hash hash,
) {
  // Preserve imports of JWKs exported by older FFI releases.
  if (identical(hash, Hash.sha1) && jwk['alg'] == 'RSA-OAEP-1') {
    return {...jwk, 'alg': 'RSA-OAEP'};
  }
  return jwk;
}

/// RSAES-OAEP private key for decryption of messages.
///
/// An [RsaOaepPrivateKey] instance holds a private RSA key for decrypting
/// messages using the RSAES-OAEP scheme as specified in [RFC 3447][1].
///
/// An [RsaOaepPrivateKey] can be imported from:
///  * [PKCS #8][2] format using [RsaOaepPrivateKey.importPkcs8Key], and,
///  * [JWK][3] format using [RsaOaepPrivateKey.importJsonWebKey].
///
/// A public-private [KeyPair] consisting of a [RsaOaepPublicKey] and a
/// [RsaOaepPrivateKey] can be generated using [RsaOaepPrivateKey.generateKey].
///
/// {@template RSAES-OAEP-Example:generate-encrypt-verify}
/// **Example**
/// {@example /example/webcrypto/rsa_oaep/rsa_oaep.dart#example}
/// {@endtemplate}
///
/// {@template RSAES-OAEP-message-size-limit}
/// The maximum message size in bytes is
/// `modulusByteLength - 2 * hashByteLength - 2`, where the modulus and hash
/// output lengths are measured in bytes.
/// Thus, [RsaOaepPublicKey.encryptBytes] is usually only used to encrypt the
/// key for symmetric cipher like [AesCbcSecretKey], [AesCtrSecretKey] or
/// [AesGcmSecretKey], after which the symmetric cipher can be used
/// encrypt/decrypt larger messages.
/// {@endtemplate}
///
/// [1]: https://www.rfc-editor.org/rfc/rfc3447
/// [2]: https://www.rfc-editor.org/rfc/rfc5208
/// [3]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class RsaOaepPrivateKey {
  final RsaOaepPrivateKeyImpl _impl;

  RsaOaepPrivateKey._(this._impl); // keep the constructor private.

  factory RsaOaepPrivateKey(RsaOaepPrivateKeyImpl impl) {
    return RsaOaepPrivateKey._(impl);
  }

  /// Import RSAES-OAEP private key in PKCS #8 format.
  ///
  /// Creates an [RsaOaepPrivateKey] from [keyData] given as the DER
  /// encoding of the _PrivateKeyInfo structure_ specified in [RFC 5208][1].
  /// The hash algorithm to be used is specified by [hash].
  ///
  /// {@macro RSA-importKey:throws-FormatException-if-KeyData}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/import_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  static Future<RsaOaepPrivateKey> importPkcs8Key(
    List<int> keyData,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaOaepPrivateKey.importPkcs8Key(
      keyData,
      hash._impl,
    );
    return RsaOaepPrivateKey._(impl);
  }

  /// Import RSAES-OAEP private key in [JSON Web Key][1] format.
  ///
  /// {@macro importJsonWebKey:jwk}
  ///
  /// JSON Web Keys imported using [RsaOaepPrivateKey.importJsonWebKey]
  /// must have `"kty": "RSA"`, and the [hash] given must match the hash
  /// algorithm implied by the `"alg"` property of the imported [jwk].
  ///
  /// {@template RSAES-OAEP-importJsonWebKey:jwk-alg-list}
  /// For importing a JWK with:
  ///  * `"alg": "RSA-OAEP"` use [Hash.sha1] (**SHA-1 is weak**),
  ///  * `"alg": "RSA-OAEP-256"` use [Hash.sha256],
  ///  * `"alg": "RSA-OAEP-384"` use [Hash.sha384], and,
  ///  * `"alg": "RSA-OAEP-512"` use [Hash.sha512].
  /// {@endtemplate}
  ///
  /// {@macro importJsonWebKey:throws-FormatException-if-jwk}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/import_private_json_web_key.dart#example}
  ///
  /// {@macro RSA-importJsonWebKey:use-key_ops}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  static Future<RsaOaepPrivateKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    Hash hash,
  ) async {
    _checkRsaPrivateJwk(jwk);
    final impl = await webCryptImpl.rsaOaepPrivateKey.importJsonWebKey(
      _normalizeLegacyRsaOaepJwkAlg(jwk, hash),
      hash._impl,
    );
    return RsaOaepPrivateKey._(impl);
  }

  /// Generate an RSAES-OAEP public/private key-pair.
  ///
  /// {@macro RSA-generateKey:modulusLength-publicExponent-hash}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/generate_key.dart#example}
  static Future<KeyPair<RsaOaepPrivateKey, RsaOaepPublicKey>> generateKey(
    int modulusLength,
    BigInt publicExponent,
    Hash hash,
  ) async {
    _checkRsaModulusLength(modulusLength);
    final (privateKeyImpl, publicKeyImpl) = await webCryptImpl.rsaOaepPrivateKey
        .generateKey(modulusLength, publicExponent, hash._impl);

    final privateKey = RsaOaepPrivateKey(privateKeyImpl);
    final publicKey = RsaOaepPublicKey(publicKeyImpl);

    return (privateKey: privateKey, publicKey: publicKey);
  }

  /// Decrypt [data] encrypted with [RsaOaepPublicKey.encryptBytes] from the
  /// matching public key.
  ///
  /// If [label] was specified when [data] was encrypted, then the same [label]
  /// must be specified during decryption. See [RsaOaepPublicKey.encryptBytes]
  /// for more information about usages for [label].
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/decrypt_bytes.dart#example}
  Future<Uint8List> decryptBytes(List<int> data, {List<int>? label}) =>
      _impl.decryptBytes(data, label: label);

  /// Export this RSAES-OAEP private key in PKCS #8 format.
  ///
  /// Returns the DER encoding of the _PrivateKeyInfo structure_ specified in
  /// [RFC 5208][1] as a list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/export_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  Future<Uint8List> exportPkcs8Key() => _impl.exportPkcs8Key();

  /// Export RSAES-OAEP private key in [JSON Web Key][1] format.
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/export_private_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}

/// RSAES-OAEP public key for decryption of messages.
///
/// An [RsaOaepPublicKey] instance holds a public RSA key for encrypting
/// messages using the RSAES-OAEP scheme as specified in [RFC 3447][1].
///
/// An [RsaOaepPublicKey] can be imported from:
///  * [SPKI][2] format using [RsaOaepPublicKey.exportSpkiKey], and,
///  * [JWK][3] format using [RsaOaepPublicKey.importJsonWebKey].
///
/// A public-private [KeyPair] consisting of a [RsaOaepPublicKey] and a
/// [RsaOaepPrivateKey] can be generated using [RsaOaepPrivateKey.generateKey].
///
/// {@macro RSAES-OAEP-Example:generate-encrypt-verify}
///
/// {@macro RSAES-OAEP-message-size-limit}
///
/// [1]: https://www.rfc-editor.org/rfc/rfc3447
/// [2]: https://www.rfc-editor.org/rfc/rfc5280
/// [3]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class RsaOaepPublicKey {
  final RsaOaepPublicKeyImpl _impl;

  RsaOaepPublicKey._(this._impl); // keep the constructor private.

  factory RsaOaepPublicKey(RsaOaepPublicKeyImpl impl) {
    return RsaOaepPublicKey._(impl);
  }

  /// Import RSAES-OAEP public key in SPKI format.
  ///
  /// Creates an [RsaOaepPublicKey] from [keyData] given as the DER
  /// encoding of the _SubjectPublicKeyInfo structure_ specified in
  /// [RFC 5280][1]. The hash algorithm to be used is specified by [hash].
  ///
  /// {@macro RSA-importKey:throws-FormatException-if-KeyData}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/import_spki_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5280
  static Future<RsaOaepPublicKey> importSpkiKey(
    List<int> keyData,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaOaepPublicKey.importSpkiKey(
      keyData,
      hash._impl,
    );
    return RsaOaepPublicKey._(impl);
  }

  /// Import RSAES-OAEP public key in [JSON Web Key][1] format.
  ///
  /// {@macro importJsonWebKey:jwk}
  ///
  /// JSON Web Keys imported using [RsaOaepPublicKey.importJsonWebKey]
  /// must have `"kty": "RSA"`, and the [hash] given must match the hash
  /// algorithm implied by the `"alg"` property of the imported [jwk].
  ///
  /// {@macro RSAES-OAEP-importJsonWebKey:jwk-alg-list}
  ///
  /// {@macro importJsonWebKey:throws-FormatException-if-jwk}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/import_public_json_web_key.dart#example}
  ///
  /// {@macro RSA-importJsonWebKey:use-key_ops}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  static Future<RsaOaepPublicKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    Hash hash,
  ) async {
    final impl = await webCryptImpl.rsaOaepPublicKey.importJsonWebKey(
      _normalizeLegacyRsaOaepJwkAlg(jwk, hash),
      hash._impl,
    );
    return RsaOaepPublicKey._(impl);
  }

  /// Encrypt [data] such that it can only be decrypted with
  /// [RsaOaepPrivateKey.decryptBytes] from the matching private key.
  ///
  /// The optional [label] may be used to provide arbitrary data that will not
  /// be encrypted, but instead specifies important context for the [data].
  /// If an [RsaOaepPublicKey] is used to encrypt multiple kinds of data,
  /// then using a unique [label] for each _kind of data_ ensures that
  /// data encrypted for one purpose cannot be reused for another purpose by
  /// an adversary.
  /// For further discussion of labels, see
  /// [section 2.1.4 of "A Proposal for an ISO Standard for Public Key Encryption"][1].
  ///
  /// The size of the [data] to be encrypted is limited to
  /// `data.length <= modulusByteLength - 2 * hashByteLength - 2`, where the
  /// modulus and hash output lengths are measured in bytes.
  /// For example, a 2048-bit RSA key with [Hash.sha256] can encrypt at most
  /// 190 bytes.
  /// For this reason, RSAES-OAEP is often used to encrypt/decrypt a random
  /// one-time key for a symmetric cipher like [AesCbcSecretKey],
  /// [AesCtrSecretKey] or [AesGcmSecretKey], after which the symmetric cipher
  /// is used to encrypt/decrypt larger messages.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/encrypt_bytes.dart#example}
  ///
  /// [1]: https://www.shoup.net/papers/iso-2_1.pdf
  // Note: A decent explanation of the [label] is available in:
  // Section 2.1.4 of "A Proposal for an ISO Standard for Public Key Encryption"
  // Version 2.1, by Victor Shoup, 2001.
  // https://www.shoup.net/papers/iso-2_1.pdf
  //
  // See also documentation for crypto/rsa in golang:
  // https://pkg.go.dev/crypto/rsa#EncryptOAEP
  Future<Uint8List> encryptBytes(List<int> data, {List<int>? label}) =>
      _impl.encryptBytes(data, label: label);

  /// Export this RSAES-OAEP public key in SPKI format.
  ///
  /// Returns the DER encoding of the _SubjectPublicKeyInfo structure_ specified
  /// in [RFC 5280][1] as a list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/export_spki_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5280
  Future<Uint8List> exportSpkiKey() => _impl.exportSpkiKey();

  /// Export RSAES-OAEP public key in [JSON Web Key][1] format.
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/rsa_oaep/export_public_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}
