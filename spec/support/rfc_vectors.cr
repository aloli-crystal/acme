# Clés et valeurs publiées dans les RFC. La clé privée est publique : elle ne
# sert qu'aux tests.
module RfcVectors
  # RFC 7515, annexe A.3.
  A3_X             = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
  A3_Y             = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
  A3_D             = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
  A3_PAYLOAD       = "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
  A3_SIGNING_INPUT = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
  A3_SIGNATURE     = "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"

  # RFC 7638, section 3.1.
  RSA_N          = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
  RSA_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

  def self.a3_key : Acme::Crypto::Key
    d, x, y = {A3_D, A3_X, A3_Y}.map { |text| Base64.decode(text) }
    Acme::Crypto::Key.from_pem(EcDer.private_pem(d, x, y))
  end

  # Clé RSA réduite à sa partie publique : l'empreinte ne demande rien de plus.
  # Les membres sont donnés dans le désordre de la RFC.
  class RsaPublicKey < Acme::Crypto::Key
    def to_pem : String
      raise "clé publique seule"
    end

    def jws_algorithm : String
      "RS256"
    end

    def public_jwk : Hash(String, String)
      {"kty" => "RSA", "n" => RSA_N, "e" => "AQAB"}
    end

    def sign(data : Bytes) : Bytes
      raise "clé publique seule"
    end
  end
end
