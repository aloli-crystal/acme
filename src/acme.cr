require "./acme/version"
require "./acme/error"
require "./acme/crypto"
require "./acme/jose"
require "./acme/challenge"
require "./acme/http_transport"
require "./acme/client"

# Bibliothèque cliente ACME (RFC 8555) pour Crystal.
#
# À ce stade, les ressources de `Acme::Client` (compte, commande) manquent
# encore. Les interfaces prévues sont décrites dans `docs/contrats.adoc`.
#
# ```
# require "acme"
#
# key = Acme::Crypto::Key.generate
# csr = Acme::Crypto.csr(key, ["example.net", "*.example.net"])
# ```
module Acme
end
