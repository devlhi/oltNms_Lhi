<?php

namespace App\Support\Telnet;

/** Normalize C-Data's strict NVT line endings without changing other input bytes. */
final class TelnetLineEnding
{
    private bool $afterCr = false;

    public function feed(string $data): string
    {
        $output = '';
        for ($i = 0, $length = strlen($data); $i < $length; $i++) {
            $byte = $data[$i];
            if ($this->afterCr) {
                $this->afterCr = false;
                if ($byte === "\n" || $byte === "\0") {
                    continue;
                }
            }

            if ($byte === "\r") {
                $output .= "\r\n";
                $this->afterCr = true;
            } elseif ($byte === "\n") {
                $output .= "\r\n";
            } else {
                $output .= $byte;
            }
        }

        return $output;
    }
}
