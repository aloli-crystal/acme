require "./acme/version"
require "./acme/error"
require "./acme/crypto"
require "./acme/jose"
require "./acme/challenge"
require "./acme/http_transport"
require "./acme/client"

# Bibliothèque cliente ACME (RFC 8555) pour Crystal.
#
# `Acme::Client` obtient les certificats ; `Acme::Crypto`, `Acme::JOSE` et
# `Acme::Challenge` s'utilisent aussi séparément. Un exemple complet figure dans
# `README.fr.adoc`.
module Acme
end
