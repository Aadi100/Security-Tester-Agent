/* secagent default YARA rules: a small, high-signal starter set. Point --option yara_rules=<path> at your own
   rules for real work. These flag obvious, commonly-malicious patterns with low false positives. */

rule php_webshell_eval
{
    meta:
        description = "PHP code that executes attacker-supplied input (classic web shell)"
        severity = "high"
    strings:
        $a = "eval($_POST" nocase
        $b = "eval($_GET" nocase
        $c = "eval($_REQUEST" nocase
        $d = "assert($_POST" nocase
        $e = "system($_GET" nocase
        $f = "shell_exec($_REQUEST" nocase
    condition:
        any of them
}

rule generic_reverse_shell
{
    meta:
        description = "A reverse shell one-liner (bash/python/nc)"
        severity = "high"
    strings:
        $a = "bash -i >& /dev/tcp/"
        $b = "nc -e /bin/sh"
        $c = "socket.socket(socket.AF_INET"
        $d = "/dev/tcp/"
    condition:
        $a or $b or ($c and $d)
}

rule hardcoded_private_key
{
    meta:
        description = "A private key committed in a file"
        severity = "high"
    strings:
        $a = "-----BEGIN RSA PRIVATE KEY-----"
        $b = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $c = "-----BEGIN PRIVATE KEY-----"
        $d = "-----BEGIN EC PRIVATE KEY-----"
    condition:
        any of them
}

rule suspicious_base64_exec
{
    meta:
        description = "Base64-decoded content piped straight into a shell or interpreter"
        severity = "medium"
    strings:
        $a = "base64 -d | bash" nocase
        $b = "base64 --decode | sh" nocase
        $c = "FromBase64String" nocase
        $d = "powershell -enc" nocase
        $e = "powershell -EncodedCommand" nocase
    condition:
        any of them
}
