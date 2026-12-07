require_relative 'common'
require 'tempfile'
require 'timeout'

require 'net/ssh'

# see Vagrantfile,playbook for env.
# we're running as net_ssh_1 user password foo
class TestSntrup761X25519Sha512 < NetSSHTest
  include IntegrationTestHelpers

  def setup
    skip "sntrup761/X25519 is not available" unless Net::SSH::Transport::Kex::Sntrup761X25519Sha512::SUPPORTED
  end

  def test_with_only_sntrup761x25519_kex
    assert_connects_with_only "sntrup761x25519-sha512"
  end

  def test_with_only_sntrup761x25519_openssh_kex
    assert_connects_with_only "sntrup761x25519-sha512@openssh.com"
  end

  private

  def assert_connects_with_only(kex)
    skip "#{kex} is not supported by this OpenSSH" unless `ssh -Q kex 2>/dev/null`.split.include?(kex)

    config_lines = File.read('/etc/ssh/sshd_config').split("\n").map { |line| line.start_with?('KexAlgorithms') ? "##{line}" : line }
    config_lines.push("KexAlgorithms #{kex}")

    Tempfile.open('empty_kh') do |f|
      f.close
      start_sshd_7_or_later(config: config_lines) do |_pid, port|
        Timeout.timeout(4) do
          ret = Net::SSH.start("localhost", "net_ssh_1", password: 'foopwd', port: port, user_known_hosts_file: [f.path]) do |ssh|
            assert_equal kex, ssh.transport.algorithms.kex
            ssh.exec! "echo 'foo'"
          end
          assert_equal "foo\n", ret
        rescue SocketError, Errno::ECONNREFUSED, Errno::EHOSTUNREACH
          sleep 0.25
          retry
        end
      end
    end
  end
end
