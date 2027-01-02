require_relative '../common'
require 'net/ssh/proxy/socks5'
require 'socket'

module NetSSH
  class TestProxySOCKS5 < NetSSHTest
    BANNER = "SSH-2.0-OpenSSH_9.6\r\n"

    def test_open_with_ipv4_bound_address
      assert_reply_is_consumed [1, 127, 0, 0, 1].pack("C*")
    end

    def test_open_with_domain_bound_address
      assert_reply_is_consumed [3, 10, "proxy.test"].pack("CCA*")
    end

    def test_open_with_ipv6_bound_address
      assert_reply_is_consumed [4, *([0] * 15), 1].pack("C*")
    end

    private

    # What follows the proxy's reply belongs to the SSH connection, so #open must read exactly the reply.
    def assert_reply_is_consumed(bound_address)
      with_socks5_proxy(bound_address) do |port|
        socket = Net::SSH::Proxy::SOCKS5.new('127.0.0.1', port).open('target.test', 22, timeout: 5)
        assert_equal BANNER, socket.read
      ensure
        socket&.close
      end
    end

    def with_socks5_proxy(bound_address)
      server = TCPServer.new('127.0.0.1', 0)
      thread = Thread.new do
        client = server.accept
        client.read(3) # version, number of methods, "no authentication"
        client.write [5, 0].pack("C*")
        client.read(5 + "target.test".length + 2) # CONNECT to target.test:22
        client.write [5, 0, 0].pack("C*") + bound_address + [1080].pack("n") + BANNER
      ensure
        client&.close
      end
      yield server.local_address.ip_port
    ensure
      thread&.join(5)
      server&.close
    end
  end
end
