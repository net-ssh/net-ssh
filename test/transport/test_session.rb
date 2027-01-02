require_relative '../common'
require 'net/ssh/transport/session'
require 'net/ssh/connection/constants'
require 'net/ssh/proxy/http'
require 'logger'
require 'socket'
require 'timeout'

# mocha adds #verify to Object, which throws off the host-key-verifier part of
# these tests.

# can't use .include? because ruby18 uses strings and ruby19 uses symbols :/
Object.send(:undef_method, :verify) if Object.instance_methods.any? { |v| v.to_sym == :verify }

module Transport
  class TestSession < NetSSHTest
    include Net::SSH::Transport::Constants

    TEST_HOST = "net.ssh.test"
    TEST_PORT = 22

    def test_constructor_defaults
      assert_equal TEST_HOST, session.host
      assert_equal TEST_PORT, session.port
      assert_instance_of(
        Net::SSH::Verifiers::AcceptNewOrLocalTunnel,
        session.host_key_verifier
      )
    end

    def test_verify_host_key_true_raises_naming_accept_new_or_local_tunnel
      error = assert_raises(ArgumentError) { session(verify_host_key: true).host_key_verifier }
      assert_equal "verify_host_key: true has been removed, use :accept_new_or_local_tunnel", error.message
    end

    def test_verify_host_key_accept_new_or_local_tunnel_uses_accept_new_or_local_tunnel_verifier
      assert_instance_of(
        Net::SSH::Verifiers::AcceptNewOrLocalTunnel,
        session(verify_host_key: :accept_new_or_local_tunnel).host_key_verifier
      )
    end

    def test_verify_host_key_nil_uses_accept_new_or_local_tunnel_verifier
      assert_instance_of(
        Net::SSH::Verifiers::AcceptNewOrLocalTunnel,
        session(verify_host_key: nil).host_key_verifier
      )
    end

    def test_verify_host_key_very_raises_naming_accept_new
      error = assert_raises(ArgumentError) { session(verify_host_key: :very).host_key_verifier }
      assert_equal "verify_host_key: :very has been removed, use :accept_new", error.message
    end

    def test_verify_host_key_accept_new_uses_accept_new_verifier
      assert_instance_of(
        Net::SSH::Verifiers::AcceptNew,
        session(verify_host_key: :accept_new).host_key_verifier
      )
    end

    def test_verify_host_key_secure_raises_naming_always
      error = assert_raises(ArgumentError) { session(verify_host_key: :secure).host_key_verifier }
      assert_equal "verify_host_key: :secure has been removed, use :always", error.message
    end

    def test_verify_host_key_false_raises_naming_never
      error = assert_raises(ArgumentError) { session(verify_host_key: false).host_key_verifier }
      assert_equal "verify_host_key: false has been removed, use :never", error.message
    end

    def test_verify_host_key_null_uses_never_verifier
      assert_instance_of(
        Net::SSH::Verifiers::Never,
        session(verify_host_key: :never).host_key_verifier
      )
    end

    def test_unknown_verify_host_key_value_raises_exception_if_value_does_not_respond_to_verify
      assert_raises(ArgumentError) { session(verify_host_key: :bogus).host_key_verifier }
    end

    def test_verify_host_key_value_responding_to_verify_should_pass_muster
      object = stub("thingy", verify: true, verify_signature: true)
      assert_equal object, session(verify_host_key: object).host_key_verifier
    end

    def test_host_key_verifier_without_verify_signature_raises
      object = stub("thingy", verify: true)
      error = assert_raises(ArgumentError) { session(verify_host_key: object).host_key_verifier }
      assert_match(/must implement verify_signature\(&block\)/, error.message)
    end

    def test_host_as_string_should_return_host_and_ip_when_port_is_default
      session!
      socket.stubs(:peer_ip).returns("1.2.3.4")
      assert_equal "#{TEST_HOST},1.2.3.4", session.host_as_string
    end

    def test_host_as_string_should_return_host_and_ip_with_port_when_port_is_not_default
      session(port: 1234) # force session to be instantiated
      socket.stubs(:peer_ip).returns("1.2.3.4")
      assert_equal "[#{TEST_HOST}]:1234,[1.2.3.4]:1234", session.host_as_string
    end

    def test_host_as_string_should_return_only_host_when_host_is_ip
      session!(host: "1.2.3.4")
      socket.stubs(:peer_ip).returns("1.2.3.4")
      assert_equal "1.2.3.4", session.host_as_string
    end

    def test_host_as_string_should_return_only_host_and_port_when_host_is_ip_and_port_is_not_default
      session!(host: "1.2.3.4", port: 1234)
      socket.stubs(:peer_ip).returns("1.2.3.4")
      assert_equal "[1.2.3.4]:1234", session.host_as_string
    end

    def test_host_as_string_should_return_only_host_when_proxy_command_is_set
      session!(host: "1.2.3.4")
      socket.stubs(:peer_ip).returns(Net::SSH::Transport::PacketStream::PROXY_COMMAND_HOST_IP)
      assert_equal "1.2.3.4", session.host_as_string
    end

    def test_host_as_string_should_return_only_host_and_port_when_host_is_ip_and_port_is_not_default_and_proxy_command_is_set
      session!(host: "1.2.3.4", port: 1234)
      socket.stubs(:peer_ip).returns(Net::SSH::Transport::PacketStream::PROXY_COMMAND_HOST_IP)
      assert_equal "[1.2.3.4]:1234", session.host_as_string
    end

    def test_close_should_cleanup_and_close_socket
      session!
      socket.expects(:cleanup)
      socket.expects(:close)
      session.close
    end

    def test_service_request_should_return_buffer
      assert_equal "\005\000\000\000\004sftp", session.service_request('sftp').to_s
    end

    def test_rekey_when_kex_is_pending_should_do_nothing
      algorithms.stubs(pending?: true)
      algorithms.expects(:rekey!).never
      session.rekey!
    end

    def test_rekey_when_no_kex_is_pending_should_initiate_rekey_and_block_until_it_completes
      algorithms.stubs(pending?: false)
      algorithms.expects(:rekey!)
      session.expects(:wait).yields
      algorithms.expects(:initialized?).returns(true)
      session.rekey!
    end

    def test_rekey_as_needed_when_kex_is_pending_should_do_nothing
      session!
      algorithms.stubs(pending?: true)
      socket.expects(:if_needs_rekey?).never
      session.rekey_as_needed
    end

    def test_rekey_as_needed_when_no_kex_is_pending_and_no_rekey_is_needed_should_do_nothing
      session!
      algorithms.stubs(pending?: false)
      socket.stubs(if_needs_rekey?: false)
      session.expects(:rekey!).never
      session.rekey_as_needed
    end

    def test_rekey_as_needed_when_no_kex_is_pending_and_rekey_is_needed_should_initiate_rekey_and_block
      session!
      algorithms.stubs(pending?: false)
      socket.expects(:if_needs_rekey?).yields
      session.expects(:rekey!)
      session.rekey_as_needed
    end

    def test_peer_should_return_hash_of_info_about_peer
      session!
      socket.stubs(peer_ip: "1.2.3.4")
      assert_equal({ ip: "1.2.3.4", port: TEST_PORT, host: TEST_HOST, canonized: "net.ssh.test,1.2.3.4" }, session.peer)
    end

    def test_next_message_should_block_until_next_message_is_available
      session.expects(:poll_message).with(:block)
      session.next_message
    end

    def test_poll_message_should_query_next_packet_using_the_given_blocking_parameter
      session!
      socket.expects(:next_packet).with(:blocking_parameter, nil).returns(nil)
      session.poll_message(:blocking_parameter)
    end

    def test_poll_message_should_query_next_packet_using_the_timeout_option
      session!(timeout: 7)
      socket.expects(:next_packet).with(:nonblock, 7).returns(nil)
      session.poll_message
    end

    def test_poll_message_should_default_to_non_blocking
      session!
      socket.expects(:next_packet).with(:nonblock, nil).returns(nil)
      session.poll_message
    end

    def test_poll_message_should_silently_handle_disconnect_packets
      session!
      socket.expects(:next_packet).returns(P(:byte, DISCONNECT, :long, 1, :string, "testing", :string, ""))
      assert_raises(Net::SSH::Disconnect) { session.poll_message }
    end

    def test_poll_message_should_silently_handle_ignore_packets
      session!
      socket.expects(:next_packet).times(2).returns(P(:byte, IGNORE, :string, "test"), nil)
      assert_nil session.poll_message
    end

    def test_poll_message_should_silently_handle_ext_info_packets
      session!
      socket.expects(:next_packet).times(2).returns(P(:byte, EXT_INFO, :long, 1, :string, "server-sig-algs", :string, "rsa-sha2-512"), nil)
      assert_nil session.poll_message
    end

    def test_server_sig_algs_should_be_nil_without_ext_info
      session!
      assert_nil session.server_sig_algs
    end

    def test_poll_message_should_store_server_sig_algs_from_ext_info
      session!
      packet = P(:byte, EXT_INFO, :long, 2, :string, "publickey-hostbound@openssh.com", :string, "0",
                 :string, "server-sig-algs", :string, "ssh-ed25519,rsa-sha2-256,rsa-sha2-512")
      socket.expects(:next_packet).times(2).returns(packet, nil)
      assert_nil session.poll_message
      assert_equal %w[ssh-ed25519 rsa-sha2-256 rsa-sha2-512], session.server_sig_algs
    end

    def test_server_sig_algs_should_be_replaced_by_a_later_ext_info
      session!
      first = P(:byte, EXT_INFO, :long, 1, :string, "server-sig-algs", :string, "ssh-ed25519")
      second = P(:byte, EXT_INFO, :long, 1, :string, "server-sig-algs", :string, "rsa-sha2-256")
      socket.expects(:next_packet).times(3).returns(first, second, nil)
      assert_nil session.poll_message
      assert_equal %w[rsa-sha2-256], session.server_sig_algs
    end

    def test_ext_info_without_server_sig_algs_should_leave_them_unset
      session!
      socket.expects(:next_packet).times(2).returns(P(:byte, EXT_INFO, :long, 1, :string, "ping@openssh.com", :string, "0"), nil)
      assert_nil session.poll_message
      assert_nil session.server_sig_algs
    end

    def test_malformed_ext_info_should_raise
      session!
      socket.expects(:next_packet).returns(P(:byte, EXT_INFO, :long, 2, :string, "server-sig-algs", :string, "ssh-ed25519"))
      assert_raises(Net::SSH::Exception) { session.poll_message }
    end

    def test_poll_message_should_silently_handle_unimplemented_packets
      session!
      socket.expects(:next_packet).times(2).returns(P(:byte, UNIMPLEMENTED, :long, 15), nil)
      assert_nil session.poll_message
    end

    def test_poll_message_should_silently_handle_debug_packets_with_always_display
      session!
      socket.expects(:next_packet).times(2).returns(P(:byte, DEBUG, :bool, true, :string, "testing", :string, ""), nil)
      assert_nil session.poll_message
    end

    def test_poll_message_should_silently_handle_debug_packets_without_always_display
      session!
      socket.expects(:next_packet).times(2).returns(P(:byte, DEBUG, :bool, false, :string, "testing", :string, ""), nil)
      assert_nil session.poll_message
    end

    def test_poll_message_should_silently_handle_kexinit_packets
      session!
      packet = P(:byte, KEXINIT, :raw, "lasdfalksdjfa;slkdfja;slkfjsdfaklsjdfa;df")
      socket.expects(:next_packet).times(2).returns(packet, nil)
      algorithms.expects(:accept_kexinit).with(packet)
      assert_nil session.poll_message
    end

    def test_poll_message_should_return_other_packets
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      socket.expects(:next_packet).returns(packet)
      assert_equal packet, session.poll_message
    end

    def test_poll_message_should_enqueue_packets_when_algorithm_disallows_packet
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      algorithms.stubs(:allow?).with(packet).returns(false)
      socket.expects(:next_packet).times(2).returns(packet, nil)
      assert_nil session.poll_message
      assert_equal [packet], session.queue
    end

    def test_poll_message_should_raise_on_disallowed_packet_during_initial_key_exchange
      session!
      packet = P(:byte, Net::SSH::Connection::Constants::CHANNEL_DATA, :long, 0, :string, "test")
      algorithms.stubs(:allow?).with(packet).returns(false)
      algorithms.stubs(:session_id).returns(nil)
      socket.expects(:next_packet).returns(packet)
      assert_raises(Net::SSH::Exception) { session.poll_message }
      assert session.queue.empty?
    end

    def test_poll_message_should_queue_channel_data_during_client_initiated_rekey
      algorithms = completed_kex_algorithms
      socket.expects(:send_packet)
      algorithms.rekey!

      socket.expects(:next_packet).times(2).returns(channel_data, nil)
      assert_nil session.poll_message
      assert_equal [channel_data], session.queue
    end

    def test_poll_message_should_queue_channel_data_during_server_initiated_rekey
      algorithms = completed_kex_algorithms
      socket.expects(:send_packet)
      socket.expects(:next_packet).times(3).returns(server_kexinit, channel_data, P(:byte, NEWKEYS))
      transport = session
      algorithms.define_singleton_method(:exchange_keys) do
        transport.next_message
        @initialized = true
      end

      assert_equal channel_data, session.poll_message
      assert session.queue.empty?
    end

    def test_poll_message_should_bound_the_queue_during_rekey
      algorithms = completed_kex_algorithms
      socket.expects(:send_packet)
      algorithms.rekey!

      socket.stubs(:next_packet).returns(channel_data)
      error = assert_raises(Net::SSH::Exception) { session.poll_message }
      assert_match(/too many packets queued/, error.message)
      assert_equal Net::SSH::Transport::Session::MAX_QUEUED_PACKETS, session.queue.size
    end

    def test_poll_message_should_raise_on_channel_data_before_first_key_exchange_completes
      session!
      Net::SSH::Transport::Algorithms.unstub(:new)
      algorithms = Net::SSH::Transport::Algorithms.new(session, session.options)
      session.instance_variable_set(:@algorithms, algorithms)
      socket.expects(:send_packet)
      algorithms.start

      socket.expects(:next_packet).returns(channel_data)
      error = assert_raises(Net::SSH::Exception) { session.poll_message }
      assert_match(/during initial key exchange/, error.message)
      assert session.queue.empty?
    end

    def test_push_should_raise_when_too_many_packets_are_queued
      packet = P(:byte, Net::SSH::Connection::Constants::CHANNEL_DATA, :long, 0, :string, "x")
      Net::SSH::Transport::Session::MAX_QUEUED_PACKETS.times { session.push(packet) }
      assert_raises(Net::SSH::Exception) { session.push(packet) }
    end

    def test_push_should_raise_when_too_many_bytes_are_queued
      packet = P(:byte, Net::SSH::Connection::Constants::CHANNEL_DATA, :long, 0, :string, "x" * 200_000)
      error = assert_raises(Net::SSH::Exception) { 200.times { session.push(packet) } }
      assert_match(/too many packets queued/, error.message)
      assert_operator session.queue.size, :<, 200
    end

    def test_poll_message_should_read_from_queue_when_next_in_queue_is_allowed_and_consume_queue_is_true
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      session.push(packet)
      socket.expects(:next_packet).never
      assert_equal packet, session.poll_message
      assert session.queue.empty?
    end

    def test_poll_message_should_not_read_from_queue_when_next_in_queue_is_not_allowed
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      algorithms.stubs(:allow?).with(packet).returns(false)
      session.push(packet)
      socket.expects(:next_packet).returns(nil)
      assert_nil session.poll_message
      assert_equal [packet], session.queue
    end

    def test_poll_message_should_not_read_from_queue_when_consume_queue_is_false
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      session.push(packet)
      socket.expects(:next_packet).returns(nil)
      assert_nil session.poll_message(:nonblock, false)
      assert_equal [packet], session.queue
    end

    def test_wait_with_block_should_return_immediately_if_block_returns_truth
      session.expects(:poll_message).never
      session.wait { true }
    end

    def test_wait_should_not_consume_queue_on_reads
      n = 0
      session.expects(:poll_message).with(:nonblock, false).returns(nil)
      session.wait { (n += 1) > 1 }
    end

    def test_wait_without_block_should_return_after_first_read
      session.expects(:poll_message).returns(nil)
      session.wait
    end

    def test_wait_should_enqueue_packets
      session!

      p1 = P(:byte, SERVICE_REQUEST, :string, "test")
      p2 = P(:byte, SERVICE_ACCEPT, :string, "test")
      socket.expects(:next_packet).times(2).returns(p1, p2)

      n = 0
      session.wait { (n += 1) > 2 }
      assert_equal [p1, p2], session.queue
    end

    def test_wait_should_sleep_until_socket_is_readable_after_an_empty_read
      session!(timeout: 7)
      session.expects(:poll_message).with(:nonblock, false).times(2).returns(nil)
      IO.expects(:select).with([socket], nil, nil, 7).returns([[socket], [], []])

      n = 0
      session.wait { (n += 1) > 2 }
    end

    def test_wait_should_sleep_without_limit_when_timeout_is_not_set
      session!
      session.expects(:poll_message).times(2).returns(nil)
      IO.expects(:select).with([socket], nil, nil, nil).returns([[socket], [], []])

      n = 0
      session.wait { (n += 1) > 2 }
    end

    def test_wait_should_raise_connection_timeout_if_socket_stays_silent
      session!(timeout: 7)
      session.expects(:poll_message).returns(nil)
      IO.expects(:select).with([socket], nil, nil, 7).returns(nil)

      error = assert_raises(Net::SSH::ConnectionTimeout) { session.wait { false } }
      assert_equal "timeout waiting for next packet", error.message
    end

    def test_wait_should_not_sleep_if_block_returns_truth_after_an_empty_read
      session!
      session.expects(:poll_message).returns(nil)
      IO.expects(:select).never

      n = 0
      session.wait { (n += 1) > 1 }
    end

    def test_wait_should_not_sleep_after_reading_a_packet
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      session.expects(:poll_message).times(2).returns(packet)
      IO.expects(:select).never

      n = 0
      session.wait { (n += 1) > 2 }
    end

    def test_wait_without_block_should_not_sleep
      session!
      session.expects(:poll_message).returns(nil)
      IO.expects(:select).never

      session.wait
    end

    def test_initialize_should_time_out_if_server_goes_silent_after_its_version
      server = TCPServer.new("127.0.0.1", 0)
      peer = nil
      acceptor = Thread.new do
        peer = server.accept
        peer.write("SSH-2.0-test\r\n")
      end

      assert_raises(Net::SSH::ConnectionTimeout) do
        Timeout.timeout(10) do
          Net::SSH::Transport::Session.new("127.0.0.1", port: server.addr[1], timeout: 0.2,
                                                        user_known_hosts_file: [], global_known_hosts_file: [])
        end
      end
    ensure
      acceptor&.kill
      peer&.close
      server&.close
    end

    def test_push_should_enqueue_packet
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      session.push(packet)
      assert_equal [packet], session.queue
    end

    def test_send_message_should_delegate_to_socket
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      socket.expects(:send_packet).with(packet)
      session.send_message(packet)
    end

    def test_enqueue_message_should_delegate_to_socket
      session!
      packet = P(:byte, SERVICE_ACCEPT, :string, "test")
      socket.expects(:enqueue_packet).with(packet)
      session.enqueue_message(packet)
    end

    def test_configure_client_should_pass_options_to_socket_client_state
      session.configure_client compression: :standard
      assert_equal :standard, socket.client.compression
    end

    def test_configure_server_should_pass_options_to_socket_server_state
      session.configure_server compression: :standard
      assert_equal :standard, socket.server.compression
    end

    def test_hint_should_set_hint_on_socket
      assert !socket.hints[:authenticated]
      session.hint :authenticated
      assert socket.hints[:authenticated]
    end

    class TestLogger < Logger
      def initialize
        @strio = StringIO.new
        super(@strio)
      end

      def messages
        @strio.string
      end
    end

    def test_log_correct_debug_with_proxy
      logger = TestLogger.new
      proxy = Net::SSH::Proxy::HTTP.new("")

      session!(logger: logger, proxy: proxy)
      assert_match "establishing connection to #{TEST_HOST}:#{TEST_PORT} through proxy", logger.messages
    end

    def test_log_correct_debug_without_proxy
      logger = TestLogger.new

      session!(logger: logger)
      assert_match "establishing connection to #{TEST_HOST}:#{TEST_PORT}", logger.messages
    end

    def test_proxy_false_should_connect_directly
      logger = TestLogger.new

      session!(logger: logger, proxy: false)
      assert_match "establishing connection to #{TEST_HOST}:#{TEST_PORT}", logger.messages
      refute_match "through proxy", logger.messages
    end

    def test_tcp_nodelay_should_be_set_by_default
      socket.expects(:setsockopt).with(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      session!
    end

    def test_no_delay_false_should_keep_nagle_on
      socket.expects(:setsockopt).never
      session!(no_delay: false)
    end

    def test_no_delay_option_should_be_ignored_when_proxy_yields_a_pipe
      reader, writer = IO.pipe
      proxy = stub("proxy", open: reader)
      Net::SSH::Transport::ServerVersion.stubs(:new).returns(server_version)
      Net::SSH::Transport::Algorithms.stubs(:new).returns(algorithms)

      assert_nothing_raised { Net::SSH::Transport::Session.new(TEST_HOST, proxy: proxy) }
    ensure
      reader&.close
      writer&.close
    end

    def test_socket_should_be_closed_when_version_negotiation_times_out
      Socket.stubs(:tcp).returns(socket)
      Net::SSH::Transport::ServerVersion.stubs(:new).raises(Net::SSH::ConnectionTimeout)
      socket.expects(:close)

      assert_raises(Net::SSH::ConnectionTimeout) { Net::SSH::Transport::Session.new(TEST_HOST) }
    end

    private

    def completed_kex_algorithms
      session!
      Net::SSH::Transport::Algorithms.unstub(:new)
      algorithms = Net::SSH::Transport::Algorithms.new(session, session.options)
      algorithms.instance_variable_set(:@session_id, "session-id")
      algorithms.instance_variable_set(:@initialized, true)
      session.instance_variable_set(:@algorithms, algorithms)
      algorithms
    end

    def channel_data
      @channel_data ||= P(:byte, Net::SSH::Connection::Constants::CHANNEL_DATA, :long, 0, :string, "x")
    end

    def server_kexinit
      P(:byte, KEXINIT, :long, 0, :long, 0, :long, 0, :long, 0,
        :string, "ecdh-sha2-nistp256", :string, "ecdsa-sha2-nistp256",
        :string, "aes256-ctr", :string, "aes256-ctr", :string, "hmac-sha2-256", :string, "hmac-sha2-256",
        :string, "none", :string, "none", :string, "", :string, "", :bool, false, :long, 0)
    end

    def socket
      @socket ||= stub("socket", hints: {})
    end

    def server_version
      @server_version ||= stub("server_version")
    end

    def algorithms
      @algorithms ||= stub("algorithms", initialized?: true, session_id: "session-id", allow?: true, start: true)
    end

    def session(options = {})
      @session ||= begin
        host = options.delete(:host) || TEST_HOST
        if (proxy = options[:proxy])
          proxy.stubs("open").returns(socket)
        else
          Socket.stubs(:tcp).with(host, options[:port] || TEST_PORT, nil, nil, connect_timeout: options[:timeout]).returns(socket)
        end
        Net::SSH::Transport::ServerVersion.stubs(:new).returns(server_version)
        Net::SSH::Transport::Algorithms.stubs(:new).returns(algorithms)

        Net::SSH::Transport::Session.new(host, options)
      end
    end
    # a simple alias to make the tests more self-documenting. the bang
    # version makes it look more like the session is being instantiated
    alias session! session
  end
end
