#!/usr/bin/perl
use strict;
use FindBin qw($Bin);

BEGIN {
    my $arm = $ENV{FRONTIER_ARM} || die "FRONTIER_ARM must be vulnerable or fixed\n";
    die "bad FRONTIER_ARM $arm\n" unless $arm eq 'vulnerable' || $arm eq 'fixed';
    my $tree = $arm eq 'fixed' ? 'Net-Server-2.018-fixed' : 'Net-Server-2.018';
    # Exactly one vendor tree is on @INC. The fixed tree differs only by the
    # CPANSec CVE-2026-124302 one-line patch.
    unshift @INC, "$Bin/.run/vendor/$tree/lib";
}
use Net::Server::PSGI;

my $arm = $ENV{FRONTIER_ARM};
my $port = shift @ARGV || die "usage: FRONTIER_ARM=vulnerable|fixed $0 PORT\n";

use Net::Server::Proto::SSLEAY ();
my $vendor_close = \&Net::Server::Proto::SSLEAY::close;
{
    no warnings 'redefine';
    *Net::Server::Proto::SSLEAY::close = sub {
        my $sock = shift;
        my $ptr = ${*$sock}{'SSLeay'} // 'undef';
        my $is_client = $sock->SSLeay_is_client ? 1 : 0;
        warn "VENDOR_CLOSE_ENTER ptr=$ptr is_client=$is_client\n";
        my $rc = $vendor_close->($sock, @_);
        warn "VENDOR_CLOSE_RETURN ptr_after=" . (${*$sock}{'SSLeay'} // 'undef') . "\n";
        return $rc;
    };
}

{
    package FrontierPSGI;
    use base qw(Net::Server::PSGI);
    sub default_server_type { 'Single' }
    sub app {
        return sub {
            my $env = shift;
            return sub {
                my $responder = shift;
                my $writer = $responder->([200, ['Content-Type' => 'text/plain', 'X-Frontier-Stream' => 'yes']]);
                warn "WRITER_REF=" . ref($writer) . " SSLEAY_PM=$INC{'Net/Server/Proto/SSLEAY.pm'}\n";
                # PSGI requires the application to close the streaming writer.
                # Net::Server then closes the same client in post_process_request.
                if ($env->{PATH_INFO} eq '/stream') {
                    my $closed = $writer->close;
                    warn "WRITER_APP_CLOSE_RC=" . (defined $closed ? $closed : 'undef') . "\n";
                }
            };
        };
    }
}

FrontierPSGI->run(
    port => $port,
    host => '127.0.0.1',
    proto => 'ssleay',
    ipv => 4,
    SSL_key_file => "$Bin/.run/key.pem",
    SSL_cert_file => "$Bin/.run/cert.pem",
    log_level => 4,
    reverse_lookups => 0,
);
