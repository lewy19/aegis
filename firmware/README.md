# ESP32 local alarm controller

This folder intentionally contains no Wi-Fi or MQTT credentials. For real deployment, use a dedicated ESP32/controller on an isolated IoT VLAN, Mosquitto TLS on 8883, per-device credentials, and signed OTA. Set fail-safe relay wiring so loss of Aegis/WAN does not stop the local alarm.

The simulator and controller state machine are implemented; generic ESPHome boards and GPIO pins differ, so no unreviewed universal pin mapping is shipped. Add a board-specific ESPHome package only after bench testing the independent local siren path, watchdog, entry/exit delays, and encrypted MQTT configuration. Do not rely on the laptop or Aegis process to sound the alarm.

Example local controller logic: arm state and contact/presence correlation execute on the ESP32 or an independently powered relay controller. MQTT reports events outward; losing MQTT affects reporting, not local siren operation. Test with Aegis powered off and the WAN unplugged.
