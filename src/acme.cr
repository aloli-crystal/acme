require "./acme/version"
require "./acme/error"
require "./acme/crypto"

# Bibliothèque cliente ACME (RFC 8555) pour Crystal.
#
# À ce stade, seules les fonctions de `Acme::Crypto` existent. Les interfaces
# prévues sont décrites dans `docs/contrats.adoc`.
#
# ```
# require "acme"
#
# key = Acme::Crypto::Key.generate
# csr = Acme::Crypto.csr(key, ["example.net", "*.example.net"])
# ```
module Acme
end
