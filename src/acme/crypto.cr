require "./error"
require "./crypto/lib_crypto"
require "./crypto/key"
require "./crypto/p256_key"
require "./crypto/csr"
require "./crypto/certificate"

module Acme
  # Clés, signatures et demandes de certificat, par libcrypto.
  #
  # Aucune primitive cryptographique n'est écrite ici : ce module ne fait
  # qu'appeler libcrypto et convertir des formats.
  module Crypto
    # Exécute le bloc avec une file d'erreurs OpenSSL vide, et la vide ensuite.
    #
    # La file appartient au fil d'exécution et non à l'appel : une erreur
    # oubliée ici ferait échouer plus tard une lecture TLS sans rapport
    # (`SSL_get_error` la consulte). Le bloc ne doit pas céder la main à une
    # autre fibre.
    protected def self.with_clean_error_queue(&)
      LibCrypto.err_clear_error
      begin
        yield
      ensure
        LibCrypto.err_clear_error
      end
    end

    # Garantit que *key* n'est pas ramassée avant ce point : à appeler après une
    # fonction C qui utilise sa clé libcrypto.
    #
    # Sans cela, le compilateur peut oublier `key` dès qu'il a lu le pointeur, et
    # un ramassage lancé par un autre fil d'exécution libérerait la clé en cours
    # d'usage. L'instruction vide oblige à garder la référence, que le
    # ramasse-miettes trouve alors dans un registre ou sur la pile.
    protected def self.keep_alive(key : Key) : Nil
      # L'adresse passe par une variable : une conversion dans `asm` fait échouer
      # le compilateur (constaté avec Crystal 1.21.1).
      address = key.object_id
      # ameba:disable Lint/UnusedExpression
      asm("" :: "r"(address) :: "volatile")
    end

    # Lève `cryptoFailure`. *operation* est le nom de la fonction C en échec ;
    # le paramètre `openssl` reprend la première erreur de la file (bibliothèque
    # et motif, jamais de donnée).
    protected def self.fail!(operation : String) : NoReturn
      params = {"operation" => operation}
      code = LibCrypto.err_get_error
      unless code == 0
        # `ERR_error_string` exige au moins 256 octets. Sans tampon, elle
        # écrirait dans une zone statique partagée entre fils d'exécution.
        buffer = uninitialized UInt8[256]
        LibCrypto.err_error_string(code, buffer.to_unsafe)
        params["openssl"] = String.new(buffer.to_unsafe)
      end
      raise Error.new("cryptoFailure", params)
    end
  end
end
