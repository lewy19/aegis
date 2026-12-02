# Home security and theft response

## Current implementation status

Phase 15 adds a hardware-neutral event simulator, schema validation, a local controller state machine, trigger correlation, a fixed playbook validator, HMAC/replay protection helper, health checks, evidence hashing, report ZIP helper, retention helper, and security tests. The shipped Home Assistant/ESP32/MQTT, camera, siren, evidence-cloud upload, dashboard views, and Telegram command adapters are not wired to live hardware yet. Do not treat this software alone as an installed alarm. Local siren logic must be deployed and tested on an independently powered controller before relying on it.

## Hardware and network

Start with door/window reed switches and a mmWave presence sensor connected to an ESP32, a supervised siren relay, and a UPS for the router/controller. Add PIR or a camera only if needed; sound classification remains off and does not save audio. Exact boards, relays, and wiring depend on local electrical codes and the chosen hardware. Use an electrician for mains wiring. Never connect a siren or smart plug that can injure someone.

Use a separate WPA2/WPA3 IoT SSID or VLAN with client isolation. Run Mosquitto on a local host with TLS on 8883, unique long credentials per device, per-topic ACLs, no anonymous access, and no WAN port forwarding. Keep broker credentials in local secret storage. Use signed OTA updates, physical tamper switches, and NTP on the controller/camera. The command helper rejects unsigned, expired, and replayed messages; it is not a substitute for TLS, broker ACLs, or device firmware validation.

## Privacy and legal checklist

- Cover only your own property. Configure camera privacy masks over neighbors' windows/compounds and public roads before enabling a camera.
- Continuous recording and audio recording are off by default. Keep audio capture disabled.
- Do not build face, license-plate, Bluetooth, or Wi-Fi identity databases. Never follow or confront anyone.
- Set `FOOTAGE_RETENTION_DAYS` (default 14); explicitly flagged incident folders are exempt from cleanup.
- Check applicable camera and data-protection law. In Kenya, review the Data Protection Act and ODPC guidance; post camera notices where required.
- Encryption keys and service credentials belong outside this repository. No cloud analytics or third-party AI processing is enabled by this phase.

## Safe setup and response

1. Run the simulator and tests first. Provision unique credentials and test on a bench with a dummy relay.
2. Test local arm, correlated trigger, siren, and disarm with Aegis, the internet, and MQTT unavailable.
3. Configure a dead-man heartbeat on a second device or external service; verify that an armed outage raises a HIGH alert.
4. Configure encrypted off-site storage yourself. The evidence helper reports missing or failed upload; it does not claim evidence is backed up.
5. During an alert: do not confront or pursue anyone. Stay safe and call emergency services yourself if needed: 999 or 112. Police are never contacted automatically.

Suggested theft preparation: enable Samsung Find My Mobile/Google Find Hub for your phone, Windows Find My Device for the laptop, full-disk encryption, a strong lock screen, and a reputable laptop tracker. Keep recovery codes offline. If a device is stolen, use the provider's official service, revoke Aegis/Google/Telegram/VirusTotal credentials, invalidate dashboard sessions, and secure accounts. Remote wipe is not implemented and is never automatic.

To create the Telegram disarm PIN hash locally, run `python -c "from getpass import getpass; from aegis.core.home.state_machine import HomeController; print(HomeController.hash_pin(getpass('PIN: ')))"` from the project root and put the output in `HOME_PIN_HASH`. Use a unique PIN and do not send the hash or PIN to Claude. Telegram disarm accepts the PIN only in a private chat; dashboard disarm requires password re-authentication (and TOTP when configured).

## What Aegis cannot do

Aegis cannot identify, track, pursue, or confront people; call police automatically; lock people in; use weapons or harmful deterrents; publish/share footage publicly; track visitor phones; use face recognition to arm, disarm, unlock, or approve; or guarantee detection. Face recognition is not implemented. The local controller is responsible for sounding the siren if Aegis or the internet is down. Alarm text should describe events and location, never label someone a criminal.
