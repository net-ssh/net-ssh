$LOAD_PATH.unshift "#{File.dirname(__FILE__)}/../lib"

if ENV["CI"]
  unless Gem.win_platform?
    require 'simplecov'
    SimpleCov.start

    #    require 'codecov'
    #    SimpleCov.formatter = SimpleCov::Formatter::Codecov
  end
end

require 'minitest'
require 'mocha/minitest'
require 'net/ssh/buffer'
require 'net/ssh/config'
require 'net/ssh/loggable'
require 'net/ssh/packet'
require 'net/ssh/transport/session'
require 'ostruct'

require 'minitest/autorun'
require_relative 'watchdog' if ENV["CI"]

# clear the default files out so that tests don't get confused by existing
# SSH config files.
$_original_config_default_files = Net::SSH::Config.default_files.dup # rubocop:disable Style/GlobalVars
Net::SSH::Config.default_files.clear

# Ensures SSH_AUTH_SOCK set outside of test scenario (e.g. on dev's machine) isn't messing up test assertions
original_ssh_auth_sock, ENV['SSH_AUTH_SOCK'] = ENV['SSH_AUTH_SOCK'], nil
Minitest.after_run { ENV['SSH_AUTH_SOCK'] = original_ssh_auth_sock }

def with_restored_default_files(&block)
  act_default_files = Net::SSH::Config.default_files.dup
  begin
    Net::SSH::Config.default_files.clear
    Net::SSH::Config.default_files.concat($_original_config_default_files) # rubocop:disable Style/GlobalVars
    yield
  ensure
    Net::SSH::Config.default_files.clear
    Net::SSH::Config.default_files.concat(act_default_files)
  end
end

def P(*args)
  Net::SSH::Packet.new(Net::SSH::Buffer.from(*args))
end

# DH key generate with OpenSSL::PKey::DH.new(512).to_pem
def dh_512bits_bn
  OpenSSL::PKey::DH.new(
    <<~DH_KEY
      -----BEGIN DH PARAMETERS-----
      MEYCQQDkZMgCTieW40x/bmCpf6m1XHERNnyOodot21UsJkCidr+T6aAcy/Oz4mWo
      aYudmZZLQz7jhz0Ut2VQUw0Nz033AgEC
      -----END DH PARAMETERS-----
    DH_KEY
  ).p
end

class NetSSHTest < Minitest::Test
  def assert_nothing_raised(&block)
    yield
  end

  # Runs the block as if the OpenSSL backend did or didn't support ssh-mldsa44-ed25519.
  def with_mldsa44_ed25519_supported(supported)
    mod = Net::SSH::Authentication::MLDSA44Ed25519
    original = mod::SUPPORTED
    mod.send(:remove_const, :SUPPORTED)
    mod.const_set(:SUPPORTED, supported)
    yield
  ensure
    mod.send(:remove_const, :SUPPORTED)
    mod.const_set(:SUPPORTED, original)
  end

  def assert_not_nil(obj, msg = nil)
    refute_nil obj, msg
  end

  # Legacy ciphers (Blowfish, CAST5, IDEA) need OpenSSL 3's legacy provider, which
  # e.g. Fedora doesn't ship, and OpenSSL::Cipher.ciphers lists them regardless (#952).
  def skip_unless_cipher_available(ssh_name)
    ossl_name = Net::SSH::Transport::CipherFactory::SSH_TO_OSSL[ssh_name]
    return if ossl_name.nil? || ossl_name == "none"

    OpenSSL::Cipher.new(ossl_name)
  rescue OpenSSL::Cipher::CipherError
    skip "#{ssh_name} (#{ossl_name}) is not available in this OpenSSL"
  end
end

class MockPrompt
  def start(info)
    @info = info
    self
  end

  def ask(message, echo)
    _ask(message, @info, echo)
  end

  def success; end
end

class MockTransport < Net::SSH::Transport::Session
  class BlockVerifier
    def initialize(block)
      @block = block
    end

    def verify(data)
      @block.call(data)
    end

    def verify_signature(&block)
      yield
    end
  end

  attr_reader :host_key_verifier
  attr_accessor :host_as_string
  attr_accessor :server_version

  attr_reader :client_options
  attr_reader :server_options
  attr_reader :hints, :queue

  attr_accessor :mock_enqueue

  def initialize(options = {})
    @options = options
    self.logger = options[:logger]
    self.host_as_string = "net.ssh.test,127.0.0.1"
    self.server_version = OpenStruct.new(version: "SSH-2.0-Ruby/Net::SSH::Test")
    @expectations = []
    @queue = []
    @hints = {}
    @socket = options[:socket]
    @algorithms = OpenStruct.new(session_id: "abcxyz123")
    verifier { |_data| true }
  end

  def send_message(message)
    buffer = Net::SSH::Buffer.new(message.to_s)
    if @expectations.empty?
      raise "got #{message.to_s.inspect} but was not expecting anything"
    else
      block = @expectations.shift
      block.call(self, Net::SSH::Packet.new(buffer))
    end
  end

  def enqueue_message(message)
    if mock_enqueue
      send_message(message)
    else
      super
    end
  end

  def pubkey_algorithms
    options[:pubkey_algorithms] || Net::SSH::Transport::Algorithms::DEFAULT_ALGORITHMS[:pubkey_algorithms]
  end

  def server_sig_algs
    options[:server_sig_algs]
  end

  def closed?
    false
  end

  def poll_message
    @queue.shift
  end

  def next_message
    @queue.shift or raise "expected a message from the server but nothing was ready to send"
  end

  def return(type, *args)
    @queue << P(:byte, type, *args)
  end

  def expect(&block)
    @expectations << block
  end

  def expect!
    expect {}
  end

  def verifier(&block)
    @host_key_verifier = BlockVerifier.new(block)
  end

  def configure_client(options)
    @client_options = options
  end

  def configure_server(options)
    @server_options = options
  end

  def hint(name, value = true)
    @hints[name] = value
  end
end
