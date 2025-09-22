/* ESP32 Exam Room Scanner - Serial output only
   - Alterna BLE scan y WiFi promiscuous sniff (channel hopping)
   - Muestra dispositivos encontrados (MAC, Vendor, Tipo, RSSI, last seen) por Serial

   Librerías requeridas:
   - "ESP32 BLE Arduino" (instalar desde Library Manager)
*/

#include <Arduino.h>
#include <BLEDevice.h>
#include <BLEUtils.h>
#include <BLEScan.h>
#include "WiFi.h"
#include "esp_wifi.h"
#include <vector>
#include <algorithm>

// Configuración: tiempos (segundos)
const int BLE_SCAN_TIME = 6;
const int WIFI_SNIFF_TIME = 6;
const int WIFI_CHANNEL_HOP_MS = 250;
const int MAX_DISPLAY = 12;

// Estructura de dispositivos detectados (con tipo y vendor)
struct DeviceInfo {
  String mac;
  int rssi;
  unsigned long lastSeen;
  int count;
  String vendor;
  String type;
};

std::vector<DeviceInfo> devices;

/* ------------------- Tabla OUI reducida ------------------- */
struct OUIEntry {
  const char* prefix;
  const char* vendor;
};

OUIEntry ouiTable[] = {
  {"F0:1A:A0", "Apple, Inc."},
  {"C0:B9:83", "Samsung Electronics"},
  {"24:64:8A", "Xiaomi Communications"},
  {"40:01:00", "Huawei Technologies"},
  {"AC:67:B2", "Intel Corporate"},
  {"24:6F:28", "Espressif Inc."},  // ESP32
  {"3C:5A:B4", "Google, Inc."},
};
const int OUI_COUNT = sizeof(ouiTable)/sizeof(ouiTable[0]);

String lookupVendor(const String& mac) {
  String prefix = mac.substring(0, 8); // primeros 3 bytes
  for (int i = 0; i < OUI_COUNT; i++) {
    if (prefix.equalsIgnoreCase(ouiTable[i].prefix)) {
      return String(ouiTable[i].vendor);
    }
  }
  return "Desconocido";
}

/* ------------------- Inferencia de tipo ------------------- */
String inferDeviceType(const String &mac, const String &vendor, const String &bleName, int rssi) {
  String name = bleName;
  name.toLowerCase();
  String v = vendor;
  v.toLowerCase();

  if (name.indexOf("airpods") >= 0 || name.indexOf("beats") >= 0 || name.indexOf("buds") >= 0)
    return "Audífonos";
  if (name.indexOf("iphone") >= 0 || name.indexOf("pixel") >= 0 || name.indexOf("galaxy") >= 0 || name.indexOf("mi ") >= 0)
    return "Teléfono";
  if (name.indexOf("macbook") >= 0 || name.indexOf("imac") >= 0 || name.indexOf("thinkpad") >= 0 || name.indexOf("dell") >= 0)
    return "Laptop";

  if (v.indexOf("espressif") >= 0) return "IoT (ESP)";
  if (v.indexOf("intel") >= 0) return "Laptop/PC";
  if (v.indexOf("apple") >= 0) return "Dispositivo Apple";
  if (v.indexOf("samsung") >= 0 || v.indexOf("xiaomi") >= 0 || v.indexOf("huawei") >= 0 || v.indexOf("google") >= 0)
    return "Teléfono/Tablet";

  return "Desconocido";
}

/* ------------------- Utilidades ------------------- */
String macToStr(const uint8_t *mac) {
  char buf[18];
  sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
          mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

void addOrUpdateDevice(const String &mac, int rssi, const String &bleName = String()) {
  unsigned long now = millis();
  for (auto &d : devices) {
    if (d.mac == mac) {
      if (rssi > d.rssi) d.rssi = rssi;
      d.lastSeen = now;
      d.count++;
      if (bleName.length() > 0) {
        d.vendor = lookupVendor(mac);
        d.type = inferDeviceType(mac, d.vendor, bleName, rssi);
      }
      return;
    }
  }
  DeviceInfo nd;
  nd.mac = mac;
  nd.rssi = rssi;
  nd.lastSeen = now;
  nd.count = 1;
  nd.vendor = lookupVendor(mac);
  nd.type = inferDeviceType(mac, nd.vendor, bleName, rssi);
  devices.push_back(nd);
}

void showDevices() {
  sort(devices.begin(), devices.end(), [](const DeviceInfo &a, const DeviceInfo &b){
    return a.lastSeen > b.lastSeen;
  });

  Serial.println(F("\n---- Dispositivos detectados ----"));
  int shown = 0;
  if (devices.empty()) Serial.println("Ninguno.");
  for (auto &d : devices) {
    if (shown >= MAX_DISPLAY) break;
    unsigned long secsAgo = (millis() - d.lastSeen) / 1000;
    Serial.printf("%2d) %s | %s | Tipo: %s | RSSI: %d dBm | visto hace: %lus | cnt: %d\n",
                  shown+1, d.mac.c_str(), d.vendor.c_str(), d.type.c_str(), d.rssi, secsAgo, d.count);
    shown++;
  }
}

/* ------------------- BLE scanning ------------------- */
class MyAdvertisedDeviceCallbacks: public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice advertisedDevice) {
    String mac = advertisedDevice.getAddress().toString().c_str();
    int rssi = advertisedDevice.getRSSI();
    String name = "";
    if (advertisedDevice.haveName()) name = advertisedDevice.getName().c_str();
    mac.toUpperCase();
    addOrUpdateDevice(mac, rssi, name);
  }
};

void doBLEScan() {
  BLEScan* pBLEScan = BLEDevice::getScan();
  pBLEScan->setAdvertisedDeviceCallbacks(new MyAdvertisedDeviceCallbacks(), false);
  pBLEScan->setActiveScan(true);
  pBLEScan->setInterval(100);
  pBLEScan->setWindow(99);
  Serial.println(F("Iniciando escaneo BLE..."));
  BLEScanResults* foundDevices = pBLEScan->start(BLE_SCAN_TIME, false);
  if (foundDevices) {
    Serial.printf("BLE: encontrados %d anuncios\n", foundDevices->getCount());
  }
  pBLEScan->clearResults();
}

/* ------------------- WiFi promiscuous sniff ------------------- */
void wifi_sniffer_callback(void* buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t *p = (wifi_promiscuous_pkt_t*)buf;
  int rssi = p->rx_ctrl.rssi;
  uint8_t *payload = p->payload;
  int sig_len = p->rx_ctrl.sig_len;
  if (sig_len < 16) return;
  char macbuf[18];
  sprintf(macbuf, "%02X:%02X:%02X:%02X:%02X:%02X",
          payload[10], payload[11], payload[12],
          payload[13], payload[14], payload[15]);
  String mac = String(macbuf);
  mac.toUpperCase();
  addOrUpdateDevice(mac, rssi);
}

void setWiFiChannel(int ch) {
  if (ch < 1) ch = 1;
  if (ch > 13) ch = 13;
  esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
}

void startWiFiSniffing(int durationSeconds) {
  Serial.println(F("Configurando WiFi promiscuo..."));
  WiFi.mode(WIFI_MODE_STA);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_callback);
  unsigned long endt = millis() + (unsigned long)durationSeconds * 1000UL;
  int channel = 1;
  while (millis() < endt) {
    setWiFiChannel(channel);
    delay(WIFI_CHANNEL_HOP_MS);
    channel++;
    if (channel > 13) channel = 1;
  }
  esp_wifi_set_promiscuous(false);
  Serial.println(F("WiFi sniffing finalizado."));
}

/* ------------------- Setup ------------------- */
void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println(F("=== ESP32 Exam Scanner - Serial mode ==="));
  BLEDevice::init("");
  WiFi.mode(WIFI_MODE_STA);
  delay(200);
}

/* ------------------- Loop principal ------------------- */
void loop() {
  doBLEScan();
  showDevices();
  delay(500);

  startWiFiSniffing(WIFI_SNIFF_TIME);
  showDevices();
  delay(500);

  unsigned long now = millis();
  for (int i = devices.size() - 1; i >= 0; --i) {
    if ((now - devices[i].lastSeen) > 5UL * 60UL * 1000UL) {
      devices.erase(devices.begin() + i);
    }
  }
}
