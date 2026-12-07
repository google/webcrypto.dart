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
/// _Counter mode_ (CTR-mode), as described in [NIST SP800-38A][1].
///
/// An [AesCtrSecretKey] can be imported from:
///  * Raw bytes using [AesCtrSecretKey.importRawKey], and,
///  * [JWK][2] format using [AesCtrSecretKey.importJsonWebKey].
///
/// A random [AesCtrSecretKey] can be generated using
/// [AesCtrSecretKey.generateKey].
///
/// {@macro AesCtrSecretKey-encryptBytes/decryptBytes:example}
///
/// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
/// [2]: https://www.rfc-editor.org/rfc/rfc7517
///
/// {@macro webcrypto.input-lifetimes}
final class AesCtrSecretKey {
  final AesCtrSecretKeyImpl _impl;

  AesCtrSecretKey._(this._impl); // keep the constructor private.

  /// Import an [AesCtrSecretKey] from raw [keyData].
  ///
  /// [KeyData] must be either:
  ///  * 16 bytes (128 bit) for AES-128, or,
  ///  * 32 bytes (256 bit) for AES-256.
  ///
  /// {@macro AES:no-support-for-AES-192}
  ///
  /// **Example**
  ///
  /// {@example /example/webcrypto/aes_ctr/import_raw_key.dart#example}
  static Future<AesCtrSecretKey> importRawKey(List<int> keyData) async {
    final impl = await webCryptImpl.aesCtrSecretKey.importRawKey(keyData);
    return AesCtrSecretKey._(impl);
  }

  /// Import an [AesCtrSecretKey] from [JSON Web Key][1].
  ///
  /// JSON Web Keys imported using [AesCtrSecretKey.importJsonWebKey]
  /// must have `"kty": "oct"`, and the `"alg"` property of the imported [jwk]
  /// must be either:
  ///  * `"alg": "A128CTR"` for AES-128, or
  ///  * `"alg": "A256CTR"` for AES-256.
  ///
  /// {@macro AES:no-support-for-AES-192}
  ///
  /// If specified the `"use"` property of the imported [jwk] must be
  /// `"use": "enc"`.
  ///
  /// {@macro importJsonWebKey:throws-FormatException-if-jwk}
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_ctr/import_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  static Future<AesCtrSecretKey> importJsonWebKey(
    Map<String, dynamic> jwk,
  ) async {
    final impl = await webCryptImpl.aesCtrSecretKey.importJsonWebKey(jwk);
    return AesCtrSecretKey._(impl);
  }

  /// Generate random [AesCtrSecretKey].
  ///
  /// The [length] is given in bits, and implies the AES variant to be used.
  /// The [length] can be either:
  ///  * 128 for AES-128, or,
  ///  * 256 for AES-256.
  ///
  /// {@macro AES:no-support-for-AES-192}
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_ctr/generate_key.dart#example}
  static Future<AesCtrSecretKey> generateKey(int length) async {
    _checkAesKeyLength(length);
    final impl = await webCryptImpl.aesCtrSecretKey.generateKey(length);
    return AesCtrSecretKey._(impl);
  }

  /// Encrypt [data] with this [AesCtrSecretKey] using AES in _Counter mode_,
  /// as specified in [NIST SP800-38A][1].
  ///
  /// {@template AesCtrSecretKey-encrypt:ctr}
  /// The operation requires a 16 bytes _initial counter block_ [counter].
  /// The [length] right most bits of [counter] are incremented for each
  /// encrypted block, the left most 128 - [length] bits are used as a nonce.
  /// The [counter] value must not be reused for subsequent messages, and
  /// the encrypted [data] must not exceed 2 ^ [length] * block-size, as this
  /// would cause counter blocks to be reused.
  /// For detailed discussion of the counter block requirements for
  /// AES-CTR, see [Appendix B of NIST SP800-38A](https://csrc.nist.gov/publications/detail/sp/800-38a/final).
  /// {@endtemplate}
  ///
  /// {@template AesCtrSecretKey-encryptBytes/decryptBytes:example}
  /// **Example**
  /// {@example /example/webcrypto/aes_ctr/encrypt_bytes.dart#example}
  /// {@endtemplate}
  ///
  /// {@template AesCtrSecretKey-compatibility-notes}
  /// > [!NOTE]
  /// > Firefox does not implement counter rollover for AES-CTR correctly.
  /// Picking a sufficiently large `length` and using a `counter` that isn't
  /// filled with 0xff will likely avoid counter rollovers.
  /// See [bug 1803105](https://bugzilla.mozilla.org/show_bug.cgi?id=1803105) for details.
  /// {@endtemplate}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  // Note. that if counter wraps around, then this is broken on Firefox.
  Future<Uint8List> encryptBytes(
    List<int> data,
    List<int> counter,
    int length,
  ) => _impl.encryptBytes(data, counter, length);

  /// Encrypt [data] with this [AesCtrSecretKey] using AES in _Counter mode_,
  /// as specified in [NIST SP800-38A][1].
  ///
  /// {@macro AesCtrSecretKey-encrypt:ctr}
  ///
  /// {@template AesCtrSecretKey-encryptStream/decryptStream:example}
  /// **Example**
  /// {@example /example/webcrypto/aes_ctr/encrypt_stream.dart#example}
  /// {@endtemplate}
  ///
  /// {@macro AesCtrSecretKey-compatibility-notes}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  Stream<Uint8List> encryptStream(
    Stream<List<int>> data,
    List<int> counter,
    int length,
  ) => _impl.encryptStream(data, counter, length);

  /// Decrypt [data] with this [AesCtrSecretKey] using AES in _Counter mode_,
  /// as specified in [NIST SP800-38A][1].
  ///
  /// {@template AesCtrSecretKey-decrypt:ctr}
  /// To decrypt [data] the same _initial counter block_ [counter] and [length]
  /// as was used for encryption must be specified. The [counter] must always
  /// be 16 bytes.
  /// See [encryptBytes] for further discussion of the _initial counter block_
  /// and [length].
  /// {@endtemplate}
  ///
  /// {@macro AesCtrSecretKey-encryptBytes/decryptBytes:example}
  ///
  /// {@macro AesCtrSecretKey-compatibility-notes}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  Future<Uint8List> decryptBytes(
    List<int> data,
    List<int> counter,
    int length,
  ) => _impl.decryptBytes(data, counter, length);

  /// Decrypt [data] with this [AesCtrSecretKey] using AES in _Counter mode_,
  /// as specified in [NIST SP800-38A][1].
  ///
  /// {@macro AesCtrSecretKey-decrypt:ctr}
  ///
  /// {@macro AesCtrSecretKey-encryptStream/decryptStream:example}
  ///
  /// {@macro AesCtrSecretKey-compatibility-notes}
  ///
  /// [1]: https://csrc.nist.gov/publications/detail/sp/800-38a/final
  Stream<Uint8List> decryptStream(
    Stream<List<int>> data,
    List<int> counter,
    int length,
  ) => _impl.decryptStream(data, counter, length);

  /// Export [AesCtrSecretKey] as raw bytes.
  ///
  /// This returns raw bytes making up the secret key.
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_ctr/export_raw_key.dart#example}
  Future<Uint8List> exportRawKey() => _impl.exportRawKey();

  /// Export [AesCtrSecretKey] as [JSON Web Key][1].
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/aes_ctr/export_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7517
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}
