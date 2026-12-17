module Acme
  class Client
    # Cherche le compte de la clé, sans en créer (RFC 8555, section 7.3.1).
    # Renvoie `nil` s'il n'existe pas.
    #
    # Les requêtes suivantes utilisent le compte trouvé.
    def find_account : Account?
      register(%({"onlyReturnExisting":true}))
    rescue error : ProblemError
      raise error unless error.code == "accountDoesNotExist"
    end

    # Crée le compte de la clé (RFC 8555, section 7.3). Si elle en a déjà un, il
    # est renvoyé tel quel et les paramètres sont ignorés.
    #
    # *contacts* contient des URL, par exemple `mailto:admin@example.net`.
    #
    # *terms_agreed* dit que la personne responsable accepte les conditions
    # d'utilisation (`directory.meta.terms_of_service`). Si l'autorité en a et
    # que ce paramètre vaut `false`, lève `termsNotAgreed` (paramètre `terms`)
    # sans rien envoyer.
    #
    # *external_account* est nécessaire si
    # `directory.meta.external_account_required?`.
    #
    # Les requêtes suivantes utilisent ce compte.
    def create_account(*, contacts : Array(String) = [] of String, terms_agreed : Bool = false,
                       external_account : ExternalAccount? = nil) : Account
      contacts.each { |contact| check_contact(contact) }
      terms = directory.meta.terms_of_service
      raise Error.new("termsNotAgreed", {"terms" => Error.printable(terms)}) if terms && !terms_agreed

      url = resource("newAccount")
      register(JSON.build do |json|
        json.object do
          json.field "contact", contacts unless contacts.empty?
          json.field "termsOfServiceAgreed", true if terms_agreed
          if external_account
            json.field("externalAccountBinding") { json.raw external_account.bind(@key, url) }
          end
        end
      end)
    end

    # État actuel du compte `account_url`.
    def account : Account
      read_account(post_as_get(kid), kid)
    end

    # Les requêtes newAccount portent la clé publique, et non l'URL du compte
    # (RFC 8555, section 6.2).
    private def register(payload : String) : Account
      response = post(resource("newAccount"), payload, kid: nil)
      url = location(response)
      account = read_account(response, url)
      @account_url = url
      account
    end

    private def read_account(response : Response, url : String) : Account
      account = parse(response) { Account.from_json(response.body) }
      account.url = url
      account
    end

    # Une URL `mailto` ne peut contenir ni en-tête (`?`), ni plusieurs adresses
    # (RFC 8555, section 7.3).
    private def check_contact(contact : String) : Nil
      scheme, separator, address = contact.partition(':')
      valid = !separator.empty? && !scheme.empty? && !address.empty?
      valid &&= !address.matches?(/[?,]/) if scheme.downcase == "mailto"
      raise Error.new("invalidContactUrl", {"contact" => Error.printable(contact)}) unless valid
    end
  end
end
