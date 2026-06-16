<?php

declare(strict_types=1);

final class NetworkLineClassifier
{
    private const OUTPUTS = [
        'ip' => 'ips.txt',
        'cidr' => 'cidrs.txt',
        'host' => 'hosts.txt',
    ];

    private array $handles = [];

    public function process(string $inputFile): void
    {
        foreach (self::OUTPUTS as $type => $file) {
            $this->handles[$type] = fopen($file.'.tmp', 'wb');
        }

        $input = fopen($inputFile, 'rb');
        while (($line = fgets($input)) !== false) {
            $this->classify(trim($line));
        }
        fclose($input);

        foreach ($this->handles as $handle) {
            fclose($handle);
        }

        foreach (self::OUTPUTS as $file) {
            exec(sprintf('sort -u -S 256M %1$s.tmp -o %1$s && rm %1$s.tmp', escapeshellarg($file)));
        }
    }

    private function classify(string $line): void
    {
        if ($line === '') {
            return;
        }

        match (true) {
            $this->isCidr($line) => $this->write('cidr', $line),
            $this->isIp($line) => $this->write('ip', $line),
            ($host = $this->extractHost($line)) !== null => $this->write('host', $host),
            default => null,
        };
    }

    private function isCidr(string $value): bool
    {
        $parts = explode('/', $value);
        if(count($parts) !== 2) {
            return false;
        }

        $ip = $parts[0];
        $netmask = $parts[1];

        if (!preg_match("/^\d+$/", $netmask)){
            return false;
        }

        $netmask = (int) $parts[1];

        if($netmask < 0) {
            return false;
        }

        if(filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $netmask <= 32;
        }

        if(filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return $netmask <= 128;
        }

        return false;
    }

    private function isIp(string $value): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP) !== false;
    }

    private function extractHost(string $value): ?string
    {
        $host = parse_url($value, PHP_URL_HOST) ?? parse_url('http://'.$value, PHP_URL_HOST);

        if (!is_string($host) || !str_contains($host, '.') || $this->isIp($host)) {
            return null;
        }

        return preg_match('/^[a-z0-9.-]+$/i', $host) ? strtolower($host) : null;
    }

    private function write(string $type, string $value): void
    {
        fwrite($this->handles[$type], $value."\n");
    }
}
