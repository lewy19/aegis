"""MQTT adapter boundary. Paho is optional; reject unless TLS and authentication are configured."""

from aegis.core.home.events import SensorEvent


def parse_payload(payload: bytes) -> SensorEvent:
    import json

    if len(payload) > 4096:
        raise ValueError("sensor payload too large")
    return SensorEvent.parse(json.loads(payload.decode("utf-8")))


def build_tls_client(host: str, port: int, username: str, password: str, ca_file: str):
    if not all((host, username, password, ca_file)) or port != 8883:
        raise ValueError("MQTT TLS endpoint, credentials, and CA file are required")
    try:
        import paho.mqtt.client as mqtt
        import ssl
    except ImportError as exc:
        raise RuntimeError("install the optional paho-mqtt package") from exc
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    client.username_pw_set(username, password)
    client.tls_set(ca_certs=ca_file, cert_reqs=ssl.CERT_REQUIRED)
    client.tls_insecure_set(False)
    return client
