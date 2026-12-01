<?php

namespace Tests\Unit;

use App\Support\Telnet\TelnetLineEnding;
use PHPUnit\Framework\TestCase;

class TelnetLineEndingTest extends TestCase
{
    public function test_normalizes_cr_lf_and_split_crlf_without_doubling(): void
    {
        $norm = new TelnetLineEnding;

        $this->assertSame("show version\r\n", $norm->feed("show version\r"));
        $this->assertSame('', $norm->feed("\n")); // trailing LF of split CRLF consumed
        $this->assertSame("show vlan\r\n", $norm->feed("show vlan\r\n"));
        $this->assertSame("a\r\nb\r\n", $norm->feed("a\nb\n"));
        $this->assertSame("x\r\n", $norm->feed("x\r\0"));
        $this->assertSame("\x03\t\x1b[A", $norm->feed("\x03\t\x1b[A"));
    }
}
