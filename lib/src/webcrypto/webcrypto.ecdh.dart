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

/// ECDH private key for deriving a shared secret.
///
/// Elliptic Curve Diffie-Hellman (ECDH) is a key agreement protocol that allows
/// two parties to establish a shared secret over an insecure channel.
/// An [EcdhPrivateKey] holds a private key that can be used to derive a
/// shared secret given the public key from a different key pair.
///
/// Instances of [EcdhPrivateKey] can be imported from:
/// * PKCS8 Key using [EcdhPrivateKey.importPkcs8Key], and,
/// * JSON Web Key using [EcdhPrivateKey.importJsonWebKey].
///
/// A key pair can be generated using [EcdhPrivateKey.generateKey].
///
/// {@template EcdhPrivateKey:example}
/// **Example**
/// {@example /example/webcrypto/ecdh/derive_bits.dart#example}
/// {@endtemplate}
///
/// {@macro webcrypto.input-lifetimes}
final class EcdhPrivateKey {
  final EcdhPrivateKeyImpl _impl;

  EcdhPrivateKey._(this._impl); // keep the constructor private.

  factory EcdhPrivateKey(EcdhPrivateKeyImpl impl) {
    return EcdhPrivateKey._(impl);
  }

  /// Import [EcdhPrivateKey] in the [PKCS #8][1] format.
  ///
  /// Creates an [EcdhPrivateKey] from [keyData] given as the DER encodeding _PrivateKeyInfo structure_ specified in [RFC 5208][1].
  /// The [curve] specified must match the curved used in [keyData].
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/import_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  static Future<EcdhPrivateKey> importPkcs8Key(
    List<int> keyData,
    EllipticCurve curve,
  ) async {
    final impl = await webCryptImpl.ecdhPrivateKey.importPkcs8Key(
      keyData,
      curve,
    );
    return EcdhPrivateKey._(impl);
  }

  /// Import ECDH private key in [JSON Web Key][1] format.
  ///
  /// {@macro importJsonWebKey:jwk}
  ///
  /// JSON Web Keys imported using [EcdhPrivateKey.importJsonWebKey] must
  /// have the following parameters:
  /// * `"kty"`: The key type must be `"EC"`.
  /// * `"crv"`: The curve used with the key. This MUST match the curve
  ///  parameter.
  /// * `"x"`: The x coordinate for the Elliptic Curve point represented
  /// as a [base64Url] encoded string. The length of this octet string MUST
  /// be the full size of a coordinate for the curve specified in the `"crv"`
  /// parameter.
  /// * `"y"`: The y coordinate for the Elliptic Curve point represented
  /// as a base64url encoded string. The length of this octet string MUST
  /// be the full size of a coordinate for the curve specified in the `"crv"`
  /// parameter.
  /// * `"d"`: The private key for the Elliptic Curve point represented as a
  /// base64url encoded string.
  ///
  /// For importing a JWK with:
  /// * `"crv": "P-256"`, use [EllipticCurve.p256],
  /// * `"crv": "P-384"`, use [EllipticCurve.p384], and,
  /// * `"crv": "P-521"`, use [EllipticCurve.p521].
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/import_private_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7518#section-6.2
  static Future<EcdhPrivateKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    EllipticCurve curve,
  ) async {
    final impl = await webCryptImpl.ecdhPrivateKey.importJsonWebKey(jwk, curve);
    return EcdhPrivateKey._(impl);
  }

  /// Generate a new [EcdhPrivateKey] and [EcdhPublicKey] pair.
  ///
  /// The [curve] parameter specifies the curve to use for the key pair.
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/generate_key.dart#example}
  ///
  static Future<KeyPair<EcdhPrivateKey, EcdhPublicKey>> generateKey(
    EllipticCurve curve,
  ) async {
    final (privateKeyImpl, publicKeyImpl) = await webCryptImpl.ecdhPrivateKey
        .generateKey(curve);

    final privateKey = EcdhPrivateKey(privateKeyImpl);
    final publicKey = EcdhPublicKey(publicKeyImpl);

    return (privateKey: privateKey, publicKey: publicKey);
  }

  /// Derive a shared secret from two ECDH key pairs using the private key from one pair
  /// and the public key from another.
  ///
  /// The shared secret is identical whether using A's private key and B's public key,
  /// or B's private key and A's public key, enabling secure key exchange between the
  /// two parties.
  ///
  /// [length] specifies the length of the derived secret in bits.
  /// The maximum length depends on the [EllipticCurve] used:
  ///   * [EllipticCurve.p256] — up to 256 bits.
  ///   * [EllipticCurve.p384] — up to 384 bits.
  ///   * [EllipticCurve.p521] — up to 528 bits.
  ///
  /// [publicKey] is [EcdhPublicKey] from the other party's ECDH key pair.
  ///
  /// Returns a [Uint8List] containing the derived shared secret.
  ///
  /// {@macro EcdhPrivateKey:example}
  // See: https://www.rfc-editor.org/rfc/rfc6090#section-4
  // Notice that this is not uniformly distributed, see also:
  // https://www.rfc-editor.org/rfc/rfc6090#appendix-B
  Future<Uint8List> deriveBits(int length, EcdhPublicKey publicKey) async {
    final publicKeyImpl = publicKey._impl;

    return _impl.deriveBits(length, publicKeyImpl);
  }

  /// Export the [EcdhPrivateKey] as a [PKCS #8][1] key.
  ///
  /// Returns the DER encoding of the _PrivateKeyInfo_ structure specified in [RFC 5208][1] as a list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/export_pkcs8_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5208
  Future<Uint8List> exportPkcs8Key() => _impl.exportPkcs8Key();

  /// Export the [EcdhPrivateKey] as a [JSON Web Key][1].
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/export_private_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7518#section-6.2
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}

///
/// {@macro webcrypto.input-lifetimes}
final class EcdhPublicKey {
  final EcdhPublicKeyImpl _impl;

  EcdhPublicKey._(this._impl); // keep the constructor private.

  factory EcdhPublicKey(EcdhPublicKeyImpl impl) {
    return EcdhPublicKey._(impl);
  }

  /// Import [EcdhPublicKey] from raw elliptic curve point.
  ///
  /// Creates an [EcdhPublicKey] from [keyData] given as the raw
  /// elliptic curve point in uncompressed format. The [curve] specified
  /// must match the curve used to generate [keyData].
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/import_raw_key.dart#example}
  static Future<EcdhPublicKey> importRawKey(
    List<int> keyData,
    EllipticCurve curve,
  ) async {
    final impl = await webCryptImpl.ecdhPublicKey.importRawKey(keyData, curve);
    return EcdhPublicKey._(impl);
  }

  /// Import [EcdhPublicKey] in the [SPKI][1] format.
  ///
  /// Creates an [EcdhPublicKey] from [keyData] given as the DER encoded
  /// _SubjectPublicKeyInfo_ structure specified in [RFC 5280][1], using the
  /// EC algorithm identifiers and point encoding specified in [RFC 5480][2].
  /// The [curve] specified must match the curve used in [keyData].
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/import_spki_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc5280
  /// [2]: https://www.rfc-editor.org/rfc/rfc5480
  ///
  /// ## Compatibility
  /// TODO: explain that Chrome can't import SPKI keys from Firefox < 72.
  ///       This is a bug in Chrome / BoringSSL (and package:webcrypto)
  ///
  /// Chrome / BoringSSL doesn't recognize `id-ecDH`, but only `id-ecPublicKey`,
  /// See: https://crbug.com/389400
  ///
  /// Chrome / BoringSSL exports `id-ecDH`, but Firefox exports
  /// `id-ecPublicKey`. Note that Firefox < 72 can import both SPKI keys
  /// exported by both Chrome, BoringSSL and Firefox. While Chrome and BoringSSL
  /// cannot import SPKI keys from Firefox < 72.
  ///
  /// Firefox 72 and later exports SPKI keys with OID `id-ecPublicKey`, thus,
  /// this is not a problem.
  static Future<EcdhPublicKey> importSpkiKey(
    List<int> keyData,
    EllipticCurve curve,
  ) async {
    final impl = await webCryptImpl.ecdhPublicKey.importSpkiKey(keyData, curve);
    return EcdhPublicKey._(impl);
  }

  /// Import ECDH public key in [JSON Web Key][1] format.
  ///
  /// {@macro importJsonWebKey:jwk}
  ///
  /// JSON Web Keys imported using [EcdhPublicKey.importJsonWebKey] must
  /// have the following parameters:
  /// * `"kty"`: The key type must be `"EC"`.
  /// * `"crv"`: The curve used with the key. This MUST match the curve
  ///  parameter.
  /// * `"x"`: The x coordinate for the Elliptic Curve point represented
  /// as a [base64Url] encoded string. The length of this octet string MUST
  /// be the full size of a coordinate for the curve specified in the `"crv"`
  /// parameter.
  /// * `"y"`: The y coordinate for the Elliptic Curve point represented
  /// as a [base64url] encoded string. The length of this octet string MUST
  /// be the full size of a coordinate for the curve specified in the `"crv"`
  /// parameter.
  ///
  /// For importing a JWK with:
  /// * `"crv": "P-256"`, use [EllipticCurve.p256],
  /// * `"crv": "P-384"`, use [EllipticCurve.p384], and,
  /// * `"crv": "P-521"`, use [EllipticCurve.p521].
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/import_public_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7518#section-6.2
  static Future<EcdhPublicKey> importJsonWebKey(
    Map<String, dynamic> jwk,
    EllipticCurve curve,
  ) async {
    final impl = await webCryptImpl.ecdhPublicKey.importJsonWebKey(jwk, curve);
    return EcdhPublicKey._(impl);
  }

  /// Export the [EcdhPublicKey] as a raw elliptic curve point.
  ///
  /// Returns the raw elliptic curve point in uncompressed format as a
  /// list of bytes.
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/export_raw_key.dart#example}
  Future<Uint8List> exportRawKey() => _impl.exportRawKey();

  /// Note: Due to bug in Chrome/BoringSSL, SPKI keys exported from Firefox < 72
  /// cannot be imported in Chrome/BoringSSL.
  /// See compatibility section in [EcdhPublicKey.importSpkiKey].
  Future<Uint8List> exportSpkiKey() => _impl.exportSpkiKey();

  /// Export the [EcdhPublicKey] as a [JSON Web Key][1].
  ///
  /// {@macro exportJsonWebKey:returns}
  ///
  /// **Example**
  /// {@example /example/webcrypto/ecdh/export_public_json_web_key.dart#example}
  ///
  /// [1]: https://www.rfc-editor.org/rfc/rfc7518#section-6.2
  Future<Map<String, dynamic>> exportJsonWebKey() => _impl.exportJsonWebKey();
}
