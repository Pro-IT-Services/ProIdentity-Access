# Which security keys work

For remote management. **At first only keys of Yubico (YubiKey), with firmware 5.7 or newer.** Later others may follow. The app shows the same list under "Which keys work?".

<!-- made from remote/attest/models_yubico.go -->
| Key | Connection | Works from firmware |
|---|---|---|
| Security Key NFC, Security Key C NFC by Yubico | USB-A, USB-C | 5.7 |
| YubiKey 5 Series: 5 NFC, 5C NFC, 5C, 5 Nano, 5C Nano, 5Ci | USB-A, USB-C, 5Ci: USB-C + Lightning | 5.7 |
| YubiKey 5 FIPS Series | USB-A, USB-C, 5Ci: USB-C + Lightning | 5.7 |
| YubiKey Bio Series | USB-A, USB-C | 5.7.2 |
<!-- end -->

**Don't work:** all of these with older firmware, blue Security Keys without a number, YubiKey 4 and older, keys of other makers, passkeys, and Windows Hello.

- **Why only from 5.7:** with older firmware the maker's proof can be forged ([Yubico's notice YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/)), and the firmware of a key can't be updated. The free app Yubico Authenticator shows it.
- **When buying:** from Yubico or an official seller, and no old stock. Yubico has shipped the 5 Series and the Security Key Series with 5.7 since 21 May 2024. In Yubico's own shop the Security Key C NFC cost about 35 € and the YubiKey 5C NFC about 70 € in December 2026.
- **Two are better than one:** keep the second one somewhere else. If one is lost, the other one takes it away.
- **Tried so far:** one YubiKey with a real computer. For all others the list follows from the numbers that Yubico and Microsoft publish, and nobody has tried them with ProIdentity Access yet.
- **No key at hand?** Then the 6-digit code from the phone will do for a start. It is less secure: a harmful program on the computer could connect to all the others, too, and watch recordings. A security key can be added at any time. Critical devices need one. **What is let in with such codes only (a person, a key, a computer) counts at once, without a waiting time.** Everybody who may confirm changes gets an alert about it. If none of you did it, switch remote management off at once: in the panel, or on the server with `proidentity remote off`.
