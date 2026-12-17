require "base64"

# Encodage DER minimal, écrit pour les tests : il ne doit rien à libcrypto ni au
# code testé.
module EcDer
  OID_EC_PUBLIC_KEY = "2a8648ce3d0201".hexbytes
  OID_P256          = "2a8648ce3d030107".hexbytes

  def self.tlv(tag : Int32, *parts : Bytes) : Bytes
    size = parts.sum(&.size)
    raise "longueur non gérée" if size > 255
    io = IO::Memory.new
    io.write_byte(tag.to_u8)
    io.write_byte(0x81_u8) if size > 127
    io.write_byte(size.to_u8)
    parts.each { |part| io.write(part) }
    io.to_slice
  end

  # Entier positif : sans zéro de tête superflu, avec un zéro si le bit de poids
  # fort est à 1.
  def self.integer(value : Bytes) : Bytes
    first = value.index { |byte| byte != 0 } || value.size - 1
    digits = value[first..]
    digits[0] >= 0x80 ? tlv(0x02, Bytes[0], digits) : tlv(0x02, digits)
  end

  # `r || s` vers `SEQUENCE { r, s }`.
  def self.signature(raw : Bytes) : Bytes
    half = raw.size // 2
    tlv(0x30, integer(raw[0, half]), integer(raw[half, half]))
  end

  # Clé privée SEC 1 (RFC 5915) sur P-256.
  def self.private_pem(d : Bytes, x : Bytes, y : Bytes) : String
    der = tlv(0x30,
      tlv(0x02, Bytes[1]),
      tlv(0x04, d),
      tlv(0xa0, tlv(0x06, OID_P256)),
      tlv(0xa1, tlv(0x03, Bytes[0, 4], x, y)))
    pem("EC PRIVATE KEY", der)
  end

  # Clé publique (SubjectPublicKeyInfo) sur P-256.
  def self.public_pem(x : Bytes, y : Bytes) : String
    der = tlv(0x30,
      tlv(0x30, tlv(0x06, OID_EC_PUBLIC_KEY), tlv(0x06, OID_P256)),
      tlv(0x03, Bytes[0, 4], x, y))
    pem("PUBLIC KEY", der)
  end

  def self.public_pem(jwk : Hash(String, String)) : String
    public_pem(Base64.decode(jwk["x"]), Base64.decode(jwk["y"]))
  end

  def self.pem(label : String, der : Bytes) : String
    "-----BEGIN #{label}-----\n#{Base64.encode(der)}-----END #{label}-----\n"
  end
end
