require "./spec_helper"

private def get(transport, url)
  transport.request("GET", url, HTTP::Headers.new, "")
end

describe Acme::DefaultHttpTransport do
  it "envoie la requête et renvoie le statut, les en-têtes et le corps" do
    handler = ->(http : HTTP::Server::Context) do
      http.response.status_code = 404
      http.response.headers["X-Type"] = http.request.headers["Content-Type"]
      http.response.headers["X-Length"] = http.request.headers["Content-Length"]
      http.response.print "#{http.request.method} #{http.request.resource} #{http.request.body.try(&.gets_to_end)}"
    end
    TLSServer.open(handler) do |server|
      transport = Acme::DefaultHttpTransport.new(ca_file: server.ca_file)
      headers = HTTP::Headers{"Content-Type" => "application/jose+json"}
      status, reply, body = transport.request("POST", server.url("/a?b=c"), headers, "{}")
      status.should eq(404)
      reply["X-Type"].should eq("application/jose+json")
      reply["X-Length"].should eq("2")
      body.should eq("POST /a?b=c {}")
      # Les en-têtes de l'appelant restent les siens.
      headers.size.should eq(1)
    end
  end

  it "accepte une réponse sans corps, à HEAD ou de statut 204" do
    handler = ->(http : HTTP::Server::Context) do
      http.response.status_code = 204 if http.request.method == "GET"
      http.response.headers["Replay-Nonce"] = "abc"
    end
    TLSServer.open(handler) do |server|
      transport = Acme::DefaultHttpTransport.new(ca_file: server.ca_file)
      {"HEAD" => 200, "GET" => 204}.each do |method, expected|
        status, headers, body = transport.request(method, server.url, HTTP::Headers.new, "")
        {status, headers["Replay-Nonce"], body}.should eq({expected, "abc", ""})
      end
    end
  end

  it "refuse un certificat inconnu" do
    TLSServer.open(->(_http : HTTP::Server::Context) { }) do |server|
      error = expect_acme_error("tlsFailure") { get(Acme::DefaultHttpTransport.new, server.url) }
      error.params["host"].should eq("127.0.0.1")
      error.params["reason"].should contain("certificate verify failed")
    end
  end

  it "refuse un certificat qui ne porte pas le nom demandé" do
    TLSServer.open(->(_http : HTTP::Server::Context) { }, name: "DNS:autre.test") do |server|
      transport = Acme::DefaultHttpTransport.new(ca_file: server.ca_file)
      expect_acme_error("tlsFailure") { get(transport, server.url) }
    end
  end

  it "ne suit pas les redirections" do
    count = 0
    handler = ->(http : HTTP::Server::Context) do
      count += 1
      http.response.redirect("/ailleurs")
    end
    TLSServer.open(handler) do |server|
      get(Acme::DefaultHttpTransport.new(ca_file: server.ca_file), server.url)[0].should eq(302)
      count.should eq(1)
    end
  end

  it "borne la taille de la réponse, même sans longueur annoncée" do
    handler = ->(http : HTTP::Server::Context) do
      http.response.headers["Transfer-Encoding"] = "chunked" if http.request.path == "/chunked"
      http.response.print "a" * 10_000
  rescue IO::Error
      # Le client a fermé la connexion.
    end
    TLSServer.open(handler) do |server|
      transport = Acme::DefaultHttpTransport.new(ca_file: server.ca_file, max_response_size: 9_999)
      {"/", "/chunked"}.each do |path|
        error = expect_acme_error("responseTooLarge") { get(transport, server.url(path)) }
        error.params.should eq({"host" => "127.0.0.1", "limit" => "9999"})
      end
      transport = Acme::DefaultHttpTransport.new(ca_file: server.ca_file, max_response_size: 10_000)
      get(transport, server.url)[2].bytesize.should eq(10_000)
    end
  end

  it "abandonne quand le serveur ne répond pas" do
    handler = ->(_http : HTTP::Server::Context) { sleep 500.milliseconds }
    TLSServer.open(handler) do |server|
      transport = Acme::DefaultHttpTransport.new(ca_file: server.ca_file, read_timeout: 50.milliseconds)
      expect_acme_error("connectionTimeout") { get(transport, server.url) }
    end
  end

  it "signale une connexion refusée" do
    socket = TCPServer.new("127.0.0.1", 0)
    port = socket.local_address.port
    socket.close
    expect_acme_error("connectionFailed") { get(Acme::DefaultHttpTransport.new, "https://127.0.0.1:#{port}/") }
  end

  it "exige une URL https bien formée" do
    [
      "http://localhost/", "ftp://localhost/", "localhost/", "/dir", "https:///dir", "", "https://",
      "https://user:pw@localhost/", "https://localhost/a b", "https://localhost/a\r\nX: y",
      "https://localhost:abc/", "https://localhost/é",
    ].each do |url|
      expect_acme_error("invalidUrl") { get(Acme::DefaultHttpTransport.new, url) }
    end
  end

  it "refuse un fichier d'autorités absent ou sans certificat" do
    error = expect_acme_error("invalidCaFile") { Acme::DefaultHttpTransport.new(ca_file: "/absent.pem") }
    error.params["path"].should eq("/absent.pem")
    file = File.tempfile("acme-ca", &.print("rien"))
    begin
      expect_acme_error("invalidCaFile") { Acme::DefaultHttpTransport.new(ca_file: file.path) }
    ensure
      file.delete
    end
  end
end
