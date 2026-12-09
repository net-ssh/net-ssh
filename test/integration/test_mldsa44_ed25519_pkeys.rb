require_relative 'common'
require 'fileutils'
require 'tmpdir'

require 'net/ssh'

# see Vagrantfile,playbook for env.
# we're running as net_ssh_1 user password foo
# and usually connecting to net_ssh_2 user password foo2pwd
class TestMLDSA44Ed25519PKeys < NetSSHTest
  include IntegrationTestHelpers

  KEY_TYPE = "ssh-mldsa44-ed25519"

  def setup
    skip "ML-DSA-44/Ed25519 is not available" unless Net::SSH::Authentication::MLDSA44Ed25519::SUPPORTED
    skip "#{KEY_TYPE} is not supported by this OpenSSH" unless `ssh -Q key 2>/dev/null`.split.include?(KEY_TYPE)
  end

  def test_in_file_with_password
    Dir.mktmpdir do |dir|
      ssh_keygen "#{dir}/id_mldsa44_ed25519", "mldsa44-ed25519", "pwd"
      set_authorized_key('net_ssh_1', "#{dir}/id_mldsa44_ed25519.pub")

      ret = Net::SSH.start("localhost", "net_ssh_1", { keys: "#{dir}/id_mldsa44_ed25519", passphrase: 'pwd' }) do |ssh|
        ssh.exec! 'echo "hello from:$USER"'
      end
      assert_equal "hello from:net_ssh_1\n", ret
    end
  end

  def test_with_only_mldsa44_ed25519_host_key
    Dir.mktmpdir do |dir|
      ssh_keygen "#{dir}/ssh_host_mldsa44_ed25519_key", "mldsa44-ed25519"

      config_lines = File.read('/etc/ssh/sshd_config').split("\n")
      config_lines = config_lines.map do |line|
        line =~ /^HostKey / ? "##{line}" : line
      end
      config_lines.push("HostKey #{dir}/ssh_host_mldsa44_ed25519_key")

      Tempfile.open('empty_kh') do |f|
        f.close
        with_sshd_config(config_lines.join("\n")) do
          ret = Net::SSH.start("localhost", "net_ssh_1", password: 'foopwd', user_known_hosts_file: [f.path]) do |ssh|
            assert_equal KEY_TYPE, ssh.transport.algorithms.host_key
            ssh.exec! "echo 'foo'"
          end
          assert_equal "foo\n", ret
        end
      end
    end
  end
end
