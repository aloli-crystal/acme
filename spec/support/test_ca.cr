# Autorité de test, par la commande `openssl`.
class TestCA
  getter certificate : String
  @key : Acme::Crypto::Key

  def initialize(@name : String)
    @key = Acme::Crypto::Key.generate
    @certificate = in_directory do |path|
      File.write("#{path}/cnf", "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n[dn]\nO=Test\nCN=#{@name}\n[ext]\nbasicConstraints=critical,CA:TRUE\n")
      File.write("#{path}/key", @key.to_pem)
      OpenSSLCli.run!(["req", "-x509", "-new", "-key", "#{path}/key", "-days", "30", "-config", "#{path}/cnf"])
    end
  end

  # Certificat PEM pour *key* et *names*.
  def issue(key : Acme::Crypto::Key, names : Array(String), days : Int32 = 90) : String
    in_directory do |path|
      File.write("#{path}/csr", EcDer.pem("CERTIFICATE REQUEST", Acme::Crypto.csr(key, names)))
      File.write("#{path}/ext", "subjectAltName=#{names.join(',') { |name| "DNS:#{name}" }}\n")
      File.write("#{path}/ca", @certificate)
      File.write("#{path}/key", @key.to_pem)
      OpenSSLCli.run!(["x509", "-req", "-in", "#{path}/csr", "-CA", "#{path}/ca", "-CAkey", "#{path}/key",
                       "-set_serial", "1", "-days", days.to_s, "-sha256", "-extfile", "#{path}/ext"])
    end
  end

  private def in_directory(&)
    path = File.tempname("acme-ca")
    Dir.mkdir(path, 0o700)
    begin
      yield path
    ensure
      FileUtils.rm_rf(path)
    end
  end
end
