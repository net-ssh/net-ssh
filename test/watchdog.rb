# Aborts the run, showing what every thread is doing, when a test hangs.
module TestWatchdog
  LIMIT = 300

  # Captured so that tests stubbing or redirecting these don't affect the watchdog.
  SLEEP = Kernel.method(:sleep)
  EXIT = Process.method(:exit!)
  LOG = $stderr

  def run
    watchdog = Thread.new do
      SLEEP.call(LIMIT)
      TestWatchdog.abort_run("#{self.class}##{name}")
    end
    super
  ensure
    watchdog.kill
  end

  def self.abort_run(test)
    $stdout.flush
    LOG.puts "\n#{test} still running after #{LIMIT} seconds, aborting"
    Thread.list.each { |thread| LOG.puts "", thread.inspect, thread.backtrace }
    LOG.flush
  ensure
    EXIT.call(1)
  end
end

Minitest::Test.prepend(TestWatchdog)
