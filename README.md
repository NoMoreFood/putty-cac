# PuTTY CAC

PuTTY CAC is a fork of PuTTY for Windows that lets you sign in to SSH servers with smart cards, hardware tokens such as YubiKeys, Windows certificates, and FIDO authenticators. You can use these keys directly in PuTTY or through Pageant, the SSH authentication agent.

The project takes its name from the Common Access Card (CAC), a smart card used by the U.S. government. The open source community maintains PuTTY CAC independently of the U.S. government.

[Download PuTTY CAC](https://github.com/NoMoreFood/putty-cac/releases) as an MSI installer or ZIP archive for x64, ARM64, or x86. The source code and binaries are free to use for any purpose under the [license](LICENSE).

## Prerequisites

Use Microsoft Windows 10 or later. The requirements depend on how you access your key.

* **Windows certificate store (CAPI)** — Use a certificate with an associated private key in the current user's Personal store. For smart cards, install the manufacturer's minidriver if Windows doesn't already support the card.
* **PKCS #11** — Install a PKCS #11 DLL that matches the architecture of the PuTTY CAC executable. Your token manufacturer or a project such as OpenSC may provide one.
* **FIDO** — Use a Windows-compatible security key. On Windows 11, you can also use a compatible Android phone or iPhone through Windows' built-in passkey support.

## Usage

1. In PuTTY, open **Connection > SSH > Certificate** and choose **Set CAPI Cert**, **Set PKCS Cert**, or **Set FIDO Key**. Selecting a key enables certificate or key authentication for the session.
2. For standard OpenSSH public key authentication, choose **Copy To Clipboard** and add the copied line to your account's `~/.ssh/authorized_keys` file on the server. Hold Shift while copying to omit the certificate subject from the comment.
3. Return to **Session**, enter the host name, and choose **Open**. Save the session first if you want to reuse the selection.

To use the same key across applications, right-click Pageant's notification area icon and choose **Add CAPI Cert**, **Add PKCS Cert**, or **Add FIDO Key**. Pageant's key list also supports **Copy To Clipboard** and the Shift shortcut.

For a walkthrough with a PIV card, see [SSH Using PuTTY-CAC](https://www.idmanagement.gov/implement/scl-ssh/#ssh-using-putty-cac).

### Creating and Importing Keys

Under **Connection > SSH > Certificate**, use **CAPI Tools** to create a self-signed certificate or **FIDO Tools** to create a key, import an OpenSSH security key file, or import resident keys from a token. **Import Keys** requires administrator privileges and `puttyimp.exe` in the same directory as `putty.exe`.

### Portable Settings

In PuTTY's **Portable** panel, choose **Export to putty.dat** and restart PuTTY. When `putty.dat` is beside the executable, PuTTY reads and saves settings there instead of in the registry. **Import from putty.dat** copies the settings back to the registry and overwrites matching values.

### Tabbed Sessions

PuTTYTab hosts independent PuTTY processes in one window. Keep `puttytab.exe` and `putty.exe` in the same directory. Run `puttytab.exe` alone to start with an empty window, or pass PuTTY arguments such as `puttytab.exe -load "My Session"` or `puttytab.exe -ssh user@example.com`.

Use the Connect Bar to enter a host or autocomplete a saved session. Double-click empty space on the tab strip to open a session. Double-click a tab to rename it, drag it to reorder it, or middle-click it to close it. Right-click a tab to change its color, assign it to a group, or lock it against accidental closure. When you exit PuTTYTab, you can close all sessions, including locked tabs, or leave them running in separate windows.

The **View** menu includes **Always on Top** and **Make URLs Clickable**.

| Action | Shortcut |
| --- | --- |
| Focus the Connect Bar | Alt+R |
| New session / Open with arguments | Ctrl+Shift+T / Ctrl+Shift+N |
| Duplicate session / Reconnect inactive session | Ctrl+Shift+D / Ctrl+Shift+R |
| Find / Find next / Find previous | Ctrl+Shift+F / Ctrl+F3 / Ctrl+Shift+F3 |
| Next / Previous tab | Ctrl+Tab / Ctrl+Shift+Tab |
| Select a tab | Ctrl+1 through Ctrl+9 |
| Move tab left / right | Ctrl+Shift+Page Up / Ctrl+Shift+Page Down |
| Close tab | Ctrl+Shift+W or Ctrl+F4 |
| Toggle full screen | F11 or Alt+Enter |

## Command Line Usage

With PuTTY, Plink, PSCP, or PSFTP, pass a certificate or FIDO key to `-i` in place of a private key file. For CAPI and PKCS #11, use the certificate's 40-digit hexadecimal SHA-1 thumbprint without spaces. For PKCS #11, append `=` and the full path to the DLL. For FIDO, use the application name from the PuTTY CAC key cache.

```bat
putty.exe -i CAPI:716B8B58D8F2C3A7F98F3F645161B1BF9818B689 user@host
putty.exe -i "PKCS:B8B58D8F2C3A7F98F3F645161B1BF9818B689716=C:\Program Files\Vendor\PKCS.dll" user@host
putty.exe -i FIDO:ssh:MyFidoKey user@host
```

Use `-i CAPI:*` to choose a certificate when connecting. With `-i CAPI:**`, PuTTY automatically selects the certificate if exactly one matches the filters. Pageant accepts the same identifiers as positional arguments, for example `pageant.exe FIDO:ssh:MyFidoKey`.

### Persistent Options

PuTTY, Plink, PSCP, PSFTP, and Pageant share the following settings across sessions and launches. You can also change most of them from Pageant's menu. Certificate filters apply to the selection dialogs and Pageant's automatic certificate loading.

| Enable | Disable | Effect |
| --- | --- | --- |
| `-autoload` | `-autoloadoff` | Load eligible CAPI certificates and cached FIDO keys when Pageant starts. |
| `-savecertlist` | `-savecertlistoff` | Remember selected certificates and FIDO keys between Pageant runs. Disabling this clears the saved list. |
| `-providerkeysfirst` | `-providerkeysfirstoff` | Offer certificates and FIDO keys before other keys. This helps on servers that limit authentication attempts. Takes effect at Pageant startup. |
| `-forcepincache` | `-forcepincacheoff` | Enable supplementary PIN caching in Pageant. |
| `-forgetpinonremoval` | `-forgetpinonremovaloff` | Clear Pageant's cached PINs when a USB token or smart card reader is unplugged. Removing a card from a connected reader does not trigger this. |
| `-certauthprompting` | `-certauthpromptingoff` | Ask for confirmation before Pageant signs with a certificate or key. |
| `-x509` | `-x509off` | Attempt X.509v3 certificate authentication with compatible servers. |
| `-smartcardlogoncertsonly` | `-smartcardlogoncertsonlyoff` | Show only certificates with the Smart Card Logon extended key usage. |
| `-trustedcertsonly` | `-trustedcertsonlyoff` | Show only certificates with a trusted chain. |
| `-ignoreexpiredcerts` | `-ignoreexpiredcertsoff` | Hide expired certificates and those that are not yet valid. |
| `-allowanycert` | `-allowanycertoff` | Bypass all certificate selection filters, including key usage checks. |

## Special Considerations

### Certificates

By default, PuTTY CAC uses the public key in the certificate for SSH authentication. A self-signed certificate works if the server authorizes that key. Administrators can restrict access to approved keys through `authorized_keys` or an `AuthorizedKeysCommand` that looks up issued keys.

For servers that support [RFC 6187](https://www.rfc-editor.org/rfc/rfc6187.html), enable **Attempt X.509v3 certificate authentication** under **Connection > SSH > Certificate > X509 Options** or use `-x509`. This experimental setting is shared with Pageant and affects the key format copied to the clipboard. If the server does not advertise or accept the certificate format, PuTTY CAC can fall back to the raw SSH public key from the same certificate.

### Post-Quantum Cryptography (PQC)

PuTTY CAC supports hybrid **key exchange** using ML-KEM or NTRU Prime independently of **user authentication**. For example, you can use `mlkem768x25519-sha256` while signing in with an RSA, ECDSA, or FIDO key.

| SSH server | Minimum version or commit | Use | Algorithm names tested with PuTTY CAC |
| --- | --- | --- | --- |
| OpenSSH Portable | [`3818a3e`](https://github.com/openssh/openssh-portable/commit/3818a3ea07024ef000380d4f5cf6b560aa396430) (development) | Public key authentication | `ssh-mldsa87-p384` |
| PKIX-SSH | [20.0](https://roumenpetrov.info/secsh/#news20261010) | Public key authentication | `ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87` |
| PKIX-SSH | [20.0](https://roumenpetrov.info/secsh/#news20261010) | X.509v3 authentication | `x509v3-mldsa-44`, `x509v3-mldsa-65`, `x509v3-mldsa-87` |
| OpenSSH Portable | [8.5p1](https://www.openssh.org/txt/release-8.5) | Key exchange | `sntrup761x25519-sha512@openssh.com` |
| OpenSSH Portable | [9.9p1](https://www.openssh.org/txt/release-9.9) | Key exchange | `sntrup761x25519-sha512`, `mlkem768x25519-sha256` |
| PKIX-SSH | [17.0](https://roumenpetrov.info/secsh/#news20250829) | Key exchange | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` |

The server must enable the selected algorithm. Tests used OpenSSH Portable development builds `3818a3e` and [`52f5010`](https://github.com/openssh/openssh-portable/commit/52f50107b6d1fe000e76c3bd14e1b81cc230e2e3) plus PKIX-SSH 20.0 and 20.1 with OpenSSL 3.5.10.

**OpenSSH** — In **CAPI Tools**, select `ssh-mldsa87-p384` and **Software** to create a Windows certificate that combines ML-DSA-87 and ECDSA P-384. OpenSSH added this algorithm after [10.6p2](https://www.openssh.org/releasenotes.html#10.6p2). On builds that support it but leave it disabled, add `PubkeyAcceptedAlgorithms +ssh-mldsa87-p384` to `sshd_config`.

**PKIX-SSH** — ML-DSA authentication requires OpenSSL 3.5 or later on the server. Use a certificate with the matching ML-DSA parameter set. For the `x509v3-` algorithms, enable [X.509v3 certificate authentication](#certificates).

**Smart cards and hardware tokens** must support signing with the selected ML-DSA parameter set. For CAPI, you also need a Windows CNG key storage provider that supports ML-DSA. For PKCS #11, the library must support the `CKM_ML_DSA` signing mechanism.

### Federal Information Processing Standards (FIPS) Compliance

PuTTY CAC uses [Microsoft's FIPS 140-validated Windows cryptographic modules](https://learn.microsoft.com/en-us/windows/security/security-foundations/certification/fips-140-validation) for certificate-based SSH authentication when the Windows version, provider, and system settings meet the applicable module's security policy. For certificates in the Windows store, PuTTY CAC requests signatures through CryptoAPI or CNG. For PKCS #11 tokens, it uses CNG to hash RSA and ECDSA authentication requests before the token signs them.

Check your hardware token manufacturer's security policy to confirm that the token signs in a FIPS-approved mode. Windows and token validations do not cover [PuTTY's own SSH session encryption and hashing](https://www.chiark.greenend.org.uk/~sgtatham/putty/faq.html#faq-export-cert).

## Notes On Building PuTTY CAC

### Prerequisites

* Visual Studio 2026 with **Desktop development with C++**, CMake tools, a Windows SDK, and MSVC build tools and ATL for x86, x64, and ARM64
* WiX Toolset v3 (`candle.exe` and `light.exe`) for MSI installers
* Windows PowerShell for ZIP archives and file hashes

### Building

For an unsigned local build, run `.\packager\build.cmd --unsigned` from the repository root. Omit `--unsigned` to sign the executables and installers with SignTool and a code-signing certificate.

The script replaces the `build` and `binaries` directories on each run. It generates Visual Studio solutions under `build\<architecture>` and writes Release executables, MSI installers, ZIP archives, and `puttycac-hash.txt` under `binaries`.

### Dependencies

PuTTYImp links statically to libfido2 and its dependencies, which are included in this repository. The packaged executables use the static C/C++ runtime.
