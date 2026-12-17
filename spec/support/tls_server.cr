require "file_utils"
require "http/server"

# Serveur HTTPS local, avec un certificat auto-signé pour `127.0.0.1`.
#
# Une adresse plutôt que `localhost` : avant Crystal 1.21, un refus de connexion
# en IPv6 empêche le repli vers IPv4.
class TLSServer
  # Répertoire temporaire qui contient `cert.pem` et `key.pem`.
  getter directory : String
  getter port : Int32

  def self.open(handler : HTTP::Server::Context ->, name : String = "IP:127.0.0.1", &)
    server = new(handler, name)
    begin
      yield server
    ensure
      server.close
    end
  end

  def initialize(handler : HTTP::Server::Context ->, name : String)
    @directory = File.tempname("acme-tls")
    Dir.mkdir(@directory, 0o700)
    write_certificate(name)
    context = OpenSSL::SSL::Context::Server.new
    context.certificate_chain = ca_file
    context.private_key = File.join(@directory, "key.pem")
    @server = HTTP::Server.new { |http| handler.call(http) }
    @port = @server.bind_tls("127.0.0.1", 0, context).port
    spawn { @server.listen }
    Fiber.yield
  end

  def ca_file : String
    File.join(@directory, "cert.pem")
  end

  def url(path : String = "/") : String
    "https://127.0.0.1:#{@port}#{path}"
  end

  def close : Nil
    @server.close
    FileUtils.rm_rf(@directory)
  end

  private def write_certificate(name : String) : Nil
    config = File.join(@directory, "openssl.cnf")
    File.write(config, <<-CNF)
      [req]
      distinguished_name = dn
      x509_extensions = ext
      prompt = no
      [dn]
      CN = banc de test
      [ext]
      subjectAltName = #{name}
      basicConstraints = critical, CA:TRUE
      CNF
    key = File.join(@directory, "key.pem")
    File.write(key, Acme::Crypto::Key.generate.to_pem)
    OpenSSLCli.run!(["req", "-x509", "-new", "-key", key, "-days", "2", "-config", config, "-out", ca_file])
  end
end
