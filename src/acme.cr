require "./acme/version"
require "./acme/error"
require "./acme/crypto"
require "./acme/jose"
require "./acme/challenge"

# Bibliothèque cliente ACME (RFC 8555) pour Crystal.
#
# À ce stade, `Acme::Crypto`, `Acme::JOSE` et `Acme::Challenge` existent. Les
# autres interfaces prévues sont décrites dans `docs/contrats.adoc`.
#
# ```
# require "acme"
#
# key = Acme::Crypto::Key.generate
# csr = Acme::Crypto.csr(key, ["example.net", "*.example.net"])
# ```
module Acme
end
