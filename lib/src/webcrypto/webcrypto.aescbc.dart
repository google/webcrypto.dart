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

/// AES secret key for symmetric encryption and decryption using AES in
/// _Cipher Block Chaining mode_ (CBC-mode), as described in
/// [NIST SP800-38A][1].
///
/// Encrypted messages are always padded in PKCS#7 mode, as described in
/// [RFC 2315 Section 10.3 step 2][2]. This padding is stripped when
/// the message is decrypted.
///
/// An [AesCbcSecretKey] can be imported from:
///  * Raw bytes using [AesCbcSecretKey.importRawKey], and,
///  * [JWK][3] format using [AesCbcSecretKey.importJsonWebKey].
///
/// A random [AesCbcSecretKey] can generated using
/// [AesCbcSecretKey.generateKey].
///
/// {@macro AesCbcSecretKey-encryptBytes/decryptBytes:example}
///
/// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
/// [2]: https://www.rfc-editor.org/rfc/rfc2315#section-10.3
/// [3]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class AesCbcSecretKey {
  final AesCbcSecretKeyImpl _impl;

  AesCbcSecretKey._(this._impl); // keep the constructor private.

  /// Import an [AesCbcSecretKey] from raw [keyData].
  ///
  /// [KeyData] must be either:
  ///  * 16 bytes (128 bit) for AES-128, or,
  ///  * 32 bytes (256 bit) for AES-256.
  ///
  /// {@template AES:no-support-for-AES-192}
  /// Support for AES-192 (24 byte keys) is intentionally omitted, in line with
  /// the [decision not support AES-192 in Chrome](https://crbug.com/533699).
  /// {@endtemplate}
  ///
  /// **Example**
  ///
  /// {@example /example/webcrypto/aes_cbc/import_raw_key.dart#example}
  static Future<AesCbcSecretKey> importRawKey(List<int> keyData) async {
    final impl = await webCryptImpl.aesCbcSecretKey.importRawKey(keyData);
    return AesCbcSecretKey._(impl);
  }

  /// Import an [AesCbcSecretKey] from [JSON Web Key][1].
  ///
  /// JSON Web Keys imported using [AesCbcSecretKey.importJsonWebKey]
  /// must have `"kty": "oct"`, and the `"alg"` property of the imported [jwk]
  /// must be either:
  ///  * `"alg": "A128CBC"` for AES-128, or
  ///  * `"alg": "A256CBC"` for AES-256.
  ///
  /// {@macro AES:no-support-for-AES-192}
  ///
  /// If specified the `"use"` property of the imported [jwk] must be
  /// `"use": "enc"`.
  ///
  /// {@macro importJsonWebKey:throws-FormatException-if-jwk}
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_cbc/import_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  // TODO: Decide if we want restrictions on "use" property" (we probably have it on web, if we don't strip it)
  // TODO: Decide if we want place restrictions on key_ops
  static Future<AesCbcSecretKey> importJsonWebKey(
    Map<String, dynamic> jwk,
  ) async {
    final impl = await webCryptImpl.aesCbcSecretKey.importJsonWebKey(jwk);
    return AesCbcSecretKey._(impl);
  }

  /// Generate random [AesCbcSecretKey].
  ///
  /// The [length] is given in bits, and implies the AES variant to be used.
  /// The [length] can be either:
  ///  * 128 for AES-128, or,
  ///  * 256 for AES-256.
  ///
  /// {@macro AES:no-support-for-AES-192}
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_cbc/generate_key.dart#example}
  static Future<AesCbcSecretKey> generateKey(int length) async {
    _checkAesKeyLength(length);
    final impl = await webCryptImpl.aesCbcSecretKey.generateKey(length);
    return AesCbcSecretKey._(impl);
  }

  /// Encrypt [data] with this [AesCbcSecretKey] using AES in _Cipher Block
  /// Chaining_ mode, as specified in [NIST SP800-38A][1].
  ///
  /// {@template AesCbcSecretKey-encrypt:iv}
  /// The operation requires a 16 bytes _initalization vector_ [iv]. The [iv]
  /// needs not be secret, but it must be unpredictable. In particular, for a
  /// given plaintext it must not be possible to predict the [iv] that will be
  /// used to encrypt the plaintext.
  /// For detailed discussion of the initialization vector requirements for
  /// AES-CBC, see [Appendix C of NIST SP800-38A](https://csrc.nist.gov/publications/detail/sp/800-38a/final).
  /// {@endtemplate}
  ///
  /// {@template AesCbcSecretKey-encrypt:padding}
  /// Encrypted output is always padded in PKCS#7 mode, as described in
  /// [RFC 2315 Section 10.3 step 2](https://www.rfc-editor.org/rfc/rfc2315#section-10.3).
  /// This padding is stripped when the message is decrypted.
  /// {@endtemplate}
  ///
  /// {@template AesCbcSecretKey-encryptBytes/decryptBytes:example}
  /// **Example**
  /// {@example /example/webcrypto/aes_cbc/encrypt_bytes.dart#example}
  /// {@endtemplate}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  Future<Uint8List> encryptBytes(List<int> data, List<int> iv) =>
      _impl.encryptBytes(data, iv);

  /// Encrypt [data] with this [AesCbcSecretKey] using AES in _Cipher Block
  /// Chaining_ mode, as specified in [NIST SP800-38A][1].
  ///
  /// {@macro AesCbcSecretKey-encrypt:iv}
  ///
  /// {@macro AesCbcSecretKey-encrypt:padding}
  ///
  /// {@template AesCbcSecretKey-encryptStream/decryptStream:example}
  /// **Example**
  /// {@example /example/webcrypto/aes_cbc/encrypt_stream.dart#example}
  /// {@endtemplate}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  Stream<Uint8List> encryptStream(Stream<List<int>> data, List<int> iv) =>
      _impl.encryptStream(data, iv);

  /// Decrypt [data] with this [AesCbcSecretKey] using AES in _Cipher Block
  /// Chaining_ mode, as specified in [NIST SP800-38A][1].
  ///
  /// {@template AesCbcSecretKey-decrypt:iv}
  /// To decrypt [data] the same _initalization vector_ [iv] as was used for
  /// encryption must be specified. The [iv] must always be 16 bytes.
  /// See [encryptBytes] for further discussion of the initialization vector.
  /// {@endtemplate}
  ///
  /// {@template AesCbcSecretKey-decrypt:padding}
  /// The encrypted [data] is always assumed to be padded in PKCS#7 mode,
  /// as described in
  /// [RFC 2315 Section 10.3 step 2](https://www.rfc-editor.org/rfc/rfc2315#section-10.3).
  /// This padding is stripped from the decrypted return value.
  /// The [encryptBytes] and [encryptStream] methods always apply this padding.
  /// {@endtemplate}
  ///
  /// {@macro AesCbcSecretKey-encryptBytes/decryptBytes:example}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  Future<Uint8List> decryptBytes(List<int> data, List<int> iv) =>
      _impl.decryptBytes(data, iv);

  /// Decrypt [data] with this [AesCbcSecretKey] using AES in _Cipher Block
  /// Chaining_ mode, as specified in [NIST SP800-38A][1].
  ///
  /// {@macro AesCbcSecretKey-decrypt:iv}
  ///
  /// {@macro AesCbcSecretKey-decrypt:padding}
  ///
  /// {@macro AesCbcSecretKey-encryptStream/decryptStream:example}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  Stream<Uint8List> decryptStream(Stream<List<int>> data, List<int> iv) =>
      _impl.decryptStream(data, iv);

  /// Export [AesCbcSecretKey] as raw bytes.
  ///
  /// This returns raw bytes making up the secret key.
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_cbc/export_raw_key.dart#example}
  Future<Uint8List> exportRawKey() => _impl.exportRawKey();

  /// Export [AesCbcSecretKey] as [JSON Web Key][1].
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_cbc/export_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}
