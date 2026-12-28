require_relative './common'

class TestKnownHosts < NetSSHTest
  def perform_test(source)
    kh = Net::SSH::KnownHosts.new(source)
    keys = kh.keys_for("github.com")
    assert_equal(1, keys.count)
    assert_equal("ssh-rsa", keys[0].ssh_type)
  end

  def test_pub_key_entry_exposes_wrapped_key
    key = OpenSSL::PKey::RSA.new(2048).public_key
    assert_same key, Net::SSH::HostKeyEntries::PubKey.new(key).key
  end

  def test_pub_key_entry_no_longer_forwards_key_methods
    entry = Net::SSH::HostKeyEntries::PubKey.new(OpenSSL::PKey::RSA.new(2048).public_key)
    Kernel.expects(:warn).never
    error = assert_raises(NoMethodError) { entry.fingerprint }
    assert_match(/call it on #key, the wrapped public key/, error.message)
    assert !entry.respond_to?(:fingerprint)
  end

  def test_key_for_when_all_hosts_are_recognized
    perform_test(path("known_hosts/github"))
  end

  def test_key_for_when_an_host_hash_is_recognized
    perform_test(path("known_hosts/github_hash"))
  end

  def test_parsing_known_hosts_empty_lines_and_comments
    perform_test(path("known_hosts/known_hosts_ignore"))
  end

  def test_keys_for_skips_entries_with_unknown_key_type
    with_config_file(lines: ["github.com rsa-sha2-512 AAAA", "github.com #{sample_key}"]) do |path|
      keys = Net::SSH::KnownHosts.new(path).keys_for("github.com")
      assert_equal(["ssh-rsa"], keys.map(&:ssh_type))
    end
  end

  def test_keys_for_raises_unsupported_key_type_for_mislabelled_blob
    blob = Net::SSH::Buffer.from(:string, "rsa-sha2-512", :bignum, rsa_key.e, :bignum, rsa_key.n).to_s
    with_config_file(lines: ["github.com ssh-rsa #{[blob].pack('m0')}"]) do |path|
      error = assert_raises(Net::SSH::UnsupportedKeyType) { Net::SSH::KnownHosts.new(path).keys_for("github.com") }
      assert_equal "unsupported key type `rsa-sha2-512'", error.message
    end
  end

  def test_missing_then_add
    Tempfile.open('github') do |f|
      f.write(File.read(path("known_hosts/github")))
      kh = Net::SSH::KnownHosts.new(f.path)
      keys = kh.keys_for("github2.com")
      assert_equal(0, keys.count)
      assert_equal([], keys.to_a)

      kh.add('github2.com', rsa_key)
      keys2 = kh.keys_for("github2.com")
      assert_equal([rsa_key.to_blob], keys2.to_a.map(&:to_blob))
    end
  end

  def test_search_for
    options = { user_known_hosts_file: path("known_hosts/github"), global_known_hosts_file: [] }
    keys = Net::SSH::KnownHosts.search_for('github.com', options)
    assert_equal(["ssh-rsa"], keys.map(&:ssh_type))
  end

  def test_search_for_with_hostname_and_right_ip_with_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: true }
    keys = Net::SSH::KnownHosts.search_for('gitlab.com,35.231.145.151', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_hostname_and_right_ip_without_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: false }
    keys = Net::SSH::KnownHosts.search_for('gitlab.com,35.231.145.151', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_hostname_and_wrong_ip_with_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: true }
    keys = Net::SSH::KnownHosts.search_for('gitlab.com,192.0.2.1', options)
    assert_equal(0, keys.count)
  end

  def test_search_for_with_hostname_and_wrong_ip_without_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: false }
    keys = Net::SSH::KnownHosts.search_for('gitlab.com,192.0.2.2', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_hostname_only_with_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: true }
    keys = Net::SSH::KnownHosts.search_for('gitlab.com', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_hostname_only_without_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: false }
    keys = Net::SSH::KnownHosts.search_for('gitlab.com', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_ip_only_with_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: true }
    keys = Net::SSH::KnownHosts.search_for('35.231.145.151', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_ip_only_without_check_host_ip
    options = { user_known_hosts_file: path("known_hosts/gitlab"), check_host_ip: false }
    keys = Net::SSH::KnownHosts.search_for('35.231.145.151', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_hostname_matching_pattern
    options = { user_known_hosts_file: path("known_hosts/misc") }
    keys = Net::SSH::KnownHosts.search_for('subdomain.gitfoo.com', options)
    assert_equal(1, keys.count)
  end

  def test_search_for_with_hostname_not_matching_pattern_1
    options = { user_known_hosts_file: path("known_hosts/misc") }
    keys = Net::SSH::KnownHosts.search_for('gitfoo.com', options)
    assert_equal(0, keys.count)
  end

  def test_search_for_with_hostname_not_matching_pattern_2
    options = { user_known_hosts_file: path("known_hosts/misc") }
    keys = Net::SSH::KnownHosts.search_for('subdomain.gitmisc.com', options)
    assert_equal(0, keys.count)
  end

  def test_search_for_with_hostname_not_matching_pattern_3
    options = { user_known_hosts_file: path("known_hosts/misc") }
    keys = Net::SSH::KnownHosts.search_for('subsubdomain.subdomain.gitfoo.com', options)
    assert_equal(1, keys.count)
  end

  def test_asterisk_matches_multiple_dots
    with_config_file(lines: ["*.git???.com #{sample_key}"]) do |path|
      options = { user_known_hosts_file: path }
      keys = Net::SSH::KnownHosts.search_for('subsubdomain.subdomain.gitfoo.com', options)
      assert_equal(1, keys.count)

      keys = Net::SSH::KnownHosts.search_for('subsubdomain.subdomain.gitfoo2.com', options)
      assert_equal(0, keys.count)
    end
  end

  def test_asterisk_matches_everything
    with_config_file(lines: ["* #{sample_key}"]) do |path|
      options = { user_known_hosts_file: path }
      keys = Net::SSH::KnownHosts.search_for('subsubdomain.subdomain.gitfoo.com', options)
      assert_equal(1, keys.count)

      keys = Net::SSH::KnownHosts.search_for('subsubdomain.subdomain.gitfoo2.com', options)
      assert_equal(1, keys.count)
    end
  end

  def test_search_for_then_add
    Tempfile.open('github') do |f|
      f.write(File.read(path("known_hosts/github")))
      options = { user_known_hosts_file: f.path }
      keys = Net::SSH::KnownHosts.search_for('github2.com', options)
      assert_equal(0, keys.count)

      keys.add_host_key(rsa_key)

      assert_equal([rsa_key.to_blob], keys.map(&:to_blob))
      keys = Net::SSH::KnownHosts.search_for('github2.com', options)
      assert_equal([rsa_key.to_blob], keys.map(&:to_blob))
    end
  end

  def test_search_for_then_add_certificate
    cert = rsa_host_cert
    Tempfile.open('known_hosts_cert') do |f|
      f.close
      options = { user_known_hosts_file: f.path, global_known_hosts_file: [] }
      keys = Net::SSH::KnownHosts.search_for('[myserver.connect.to]:3022', options)
      assert_equal(0, keys.count)

      keys.add_host_key(cert)

      keys2 = Net::SSH::KnownHosts.search_for('[myserver.connect.to]:3022', options)
      assert_equal(['ssh-rsa'], keys2.map(&:ssh_type))
      assert_equal([cert.key.to_blob], keys2.map(&:to_blob))
      assert(keys2.any? { |k| k.matches_key?(cert) })
    end
  end

  def test_accept_new_does_not_duplicate_certificate_entry
    require 'net/ssh/verifiers/accept_new_or_local_tunnel'
    cert = rsa_host_cert
    Tempfile.open('known_hosts_cert_dup') do |f|
      f.close
      options = { user_known_hosts_file: f.path, global_known_hosts_file: [] }
      session = Object.new
      session.define_singleton_method(:port) { 3022 }
      session.define_singleton_method(:peer) { { ip: '198.51.100.1' } }
      session.define_singleton_method(:host_keys) do
        Net::SSH::KnownHosts.search_for('[myserver.connect.to]:3022', options)
      end

      verifier = Net::SSH::Verifiers::AcceptNewOrLocalTunnel.new
      args = {
        key: cert,
        key_blob: cert.to_blob,
        fingerprint: cert.fingerprint('SHA256'),
        session: session
      }

      assert verifier.verify(args)
      assert verifier.verify(args)
      assert_equal(1, File.readlines(f.path).count)

      # When the host renews its certificate with the same underlying key,
      # accept_new connects without raising HostKeyMismatch.
      renewed_cert = build_host_cert(cert.key, OpenSSL::PKey::RSA.new(2048))
      renewed_args = {
        key: renewed_cert,
        key_blob: renewed_cert.to_blob,
        fingerprint: renewed_cert.fingerprint('SHA256'),
        session: session
      }
      assert verifier.verify(renewed_args)
      assert_equal(1, File.readlines(f.path).count)
    end
  end

  def test_revoked_certificate_entry_is_recognized
    cert = rsa_host_cert
    blob = [Net::SSH::Buffer.from(:key, cert).to_s].pack('m0')
    with_config_file(lines: ["@revoked myserver.connect.to #{cert.ssh_type} #{blob}"]) do |path|
      options = { user_known_hosts_file: path, global_known_hosts_file: [] }
      keys = Net::SSH::KnownHosts.search_for('myserver.connect.to', options)
      assert keys.revoked?(cert)
      assert keys.revoked?(cert.key), "cert-type @revoked entry should revoke the underlying key"
      renewed = build_host_cert(cert.key, OpenSSL::PKey::RSA.new(2048))
      assert keys.revoked?(renewed), "cert-type @revoked entry should revoke renewed certificates using the same key"
    end
  end

  def test_ecdsa_certificate_entry_is_recognized
    host_key = OpenSSL::PKey::EC.generate('prime256v1')
    cert = build_host_cert(host_key, OpenSSL::PKey::RSA.new(2048))
    Tempfile.open('known_hosts_ecdsa_cert') do |f|
      f.close
      options = { user_known_hosts_file: f.path, global_known_hosts_file: [] }
      Net::SSH::KnownHosts.new(f.path).add('ecdsa-host.example', cert)
      keys = Net::SSH::KnownHosts.search_for('ecdsa-host.example', options)
      assert_equal(['ecdsa-sha2-nistp256'], keys.map(&:ssh_type))
      assert_equal([host_key.to_blob], keys.map(&:to_blob))
      assert(keys.any? { |k| k.matches_key?(cert) })
    end
  end

  def rsa_host_cert
    @rsa_host_cert ||= build_host_cert(OpenSSL::PKey::RSA.new(2048), OpenSSL::PKey::RSA.new(2048))
  end

  def build_host_cert(host_key, ca_key)
    require 'net/ssh/authentication/certificate'
    cert = Net::SSH::Authentication::Certificate.new
    cert.key = host_key
    cert.serial = 1
    cert.type = :host
    cert.key_id = 'host-cert'
    cert.valid_principals = ['myserver.connect.to']
    cert.valid_after = Time.now - 60
    cert.valid_before = Time.now + 3600
    cert.critical_options = {}
    cert.extensions = {}
    cert.reserved = ''
    cert.sign!(ca_key)
    cert
  end

  def test_search_for_then_add_mldsa44_ed25519_key
    skip "ML-DSA-44/Ed25519 is not available" unless Net::SSH::Authentication::MLDSA44Ed25519::SUPPORTED

    mldsa_key = Net::SSH::Authentication::MLDSA44Ed25519::PrivKey.new("\x01" * 64).public_key
    Tempfile.open('known_hosts') do |f|
      options = { user_known_hosts_file: f.path }
      keys = Net::SSH::KnownHosts.search_for('mldsa.example.com', options)
      assert_equal(0, keys.count)

      keys.add_host_key(mldsa_key)

      keys = Net::SSH::KnownHosts.search_for('mldsa.example.com', options)
      assert_equal([mldsa_key.to_blob], keys.map(&:to_blob))
      assert keys.first.matches_key?(mldsa_key)
    end
  end

  def test_search_for_mldsa44_ed25519_key_from_file
    skip "ML-DSA-44/Ed25519 is not available" unless Net::SSH::Authentication::MLDSA44Ed25519::SUPPORTED

    mldsa_key = Net::SSH::Authentication::MLDSA44Ed25519::PrivKey.new("\x01" * 64).public_key
    with_config_file(lines: ["mldsa.example.com ssh-mldsa44-ed25519 #{[mldsa_key.to_blob].pack('m0')}"]) do |path|
      keys = Net::SSH::KnownHosts.search_for('mldsa.example.com', user_known_hosts_file: path, global_known_hosts_file: [])
      assert_equal([mldsa_key.to_blob], keys.map(&:to_blob))
    end
  end

  def path(relative_path)
    File.join(File.dirname(__FILE__), relative_path)
  end

  def sample_key
    "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEAq2A7hRGmdnm9tUDbO9IDSwBK6TbQa+PXYPCPy6rbTrTtw7PHkccKrpp0yVhp5HdEIcKr6pLlVDBfOLX9QUsyCOV0wzfjIJNlGEYsdlLJizHhbn2mUjvSAHQqZETYP81eFzLQNnPHt4EVVUh7VfDESU84KezmD5QlWpXLmvU31/yMf+Se8xhHTvKSCZIFImWwoG6mbUoWf9nzpIoaSjB+weqqUUmpaaasXVal72J+UX2B+2RPW3RcT0eOzQgqlJL3RKrTJvdsjE3JEAvGq3lGHSZXy28G3skua2SmVi/w4yCE6gbODqnTWlg7+wC604ydGXA8VJiS5ap43JXiUFFAaQ=="
  end

  def with_config_file(lines: [], &block)
    Tempfile.open('known_hosts') do |f|
      f.write(lines.join("\n"))
      f.close
      yield(f.path)
    end
  end

  def rsa_key
    n = 0x7766554433221100
    e = 0xffeeddccbbaa9988
    asn1 = OpenSSL::ASN1::Sequence(
      [
        OpenSSL::ASN1::Integer(n),
        OpenSSL::ASN1::Integer(e)
      ]
    )
    OpenSSL::PKey::RSA.new(asn1.to_der)
  end
end

class TestCertAuthority < NetSSHTest
  def make_cert(valid_principals: [], valid_after: nil, valid_before: nil)
    OpenStruct.new(
      valid_principals: valid_principals,
      valid_after: valid_after,
      valid_before: valid_before
    )
  end

  def ca
    Net::SSH::HostKeyEntries::CertAuthority.new(OpenStruct.new(to_blob: "ca-blob"))
  end

  # matches_principal?

  def test_matches_principal_when_hostname_is_listed
    cert = make_cert(valid_principals: ["server.example.com", "other.example.com"])
    assert ca.matches_principal?(cert, "server.example.com")
  end

  def test_matches_principal_rejects_unlisted_hostname
    cert = make_cert(valid_principals: ["server.example.com"])
    refute ca.matches_principal?(cert, "other.example.com")
  end

  def test_matches_principal_allows_all_when_principals_empty
    cert = make_cert(valid_principals: [])
    assert ca.matches_principal?(cert, "any.host.example.com")
  end

  def test_matches_principal_with_wildcard_pattern
    cert = make_cert(valid_principals: ["*.example.com"])
    assert ca.matches_principal?(cert, "server.example.com")
  end

  def test_matches_principal_wildcard_does_not_match_other_domain
    cert = make_cert(valid_principals: ["*.example.com"])
    refute ca.matches_principal?(cert, "server.evil.com")
  end

  # matches_validity?

  def test_matches_validity_for_cert_within_window
    cert = make_cert(valid_after: Time.now - 3600, valid_before: Time.now + 3600)
    assert ca.matches_validity?(cert)
  end

  def test_matches_validity_rejects_expired_cert
    cert = make_cert(valid_after: Time.now - 7200, valid_before: Time.now - 3600)
    refute ca.matches_validity?(cert)
  end

  def test_matches_validity_rejects_not_yet_valid_cert
    cert = make_cert(valid_after: Time.now + 3600, valid_before: Time.now + 7200)
    refute ca.matches_validity?(cert)
  end

  def test_matches_validity_when_valid_after_is_nil
    cert = make_cert(valid_after: nil, valid_before: Time.now + 3600)
    assert ca.matches_validity?(cert)
  end

  def test_matches_validity_when_valid_before_is_nil
    cert = make_cert(valid_after: Time.now - 3600, valid_before: nil)
    assert ca.matches_validity?(cert)
  end

  def test_matches_validity_when_both_bounds_are_nil
    cert = make_cert(valid_after: nil, valid_before: nil)
    assert ca.matches_validity?(cert)
  end
end

class TestHostKeysHostname < NetSSHTest
  def make_host_keys(host)
    Net::SSH::HostKeys.new([], host, nil)
  end

  def test_hostname_plain
    assert_equal "server.example.com", make_host_keys("server.example.com").hostname
  end

  def test_hostname_strips_ip
    assert_equal "server.example.com", make_host_keys("server.example.com,1.2.3.4").hostname
  end

  def test_hostname_strips_port
    assert_equal "server.example.com", make_host_keys("[server.example.com]:2222").hostname
  end

  def test_hostname_strips_port_and_ip
    assert_equal "server.example.com",
                 make_host_keys("[server.example.com]:2222,[1.2.3.4]:2222").hostname
  end
end
