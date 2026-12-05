import type { HardwareDeviceProfile, HardwareFinding } from '../types/sast';

export const HARDWARE_PROFILES: HardwareDeviceProfile[] = [
  {
    id: 'badusb-composite',
    deviceName: 'Generic Flash Drive + Composite HID',
    transport: 'USB-C / OTG',
    vendorId: '0x1234',
    productId: '0xabcd',
    serialNumber: '000000000000',
    manufacturer: 'Unverified Generic Corp',
    serialInterfaces: ['/dev/ttyACM0 (115200 baud)'],
    usbClasses: ['0x08 Mass Storage (MSC)', '0x03 HID Keyboard', '0x02 CDC-ACM Serial'],
    storageFormat: 'FAT32 (Auto-Mount RW)',
    debugBridgeStatus: 'UART Boot Console Active',
    dmaProtection: 'Not Applicable',
    rawDescriptorLog: `Bus 002 Device 009: ID 1234:abcd Unverified Generic Corp
bDeviceClass            0 (Defined at Interface level)
idVendor           0x1234
idProduct          0xabcd
iProduct                2 FlashMassStorage_v2
iSerial                 3 000000000000
Interface 0: bInterfaceClass 8 Mass Storage (Bulk-Only)
Interface 1: bInterfaceClass 3 Human Interface Device (Boot Keyboard)
Interface 2: bInterfaceClass 2 Communications CDC-ACM (/dev/ttyACM0)`,
  },
  {
    id: 'rogue-adb-otg',
    deviceName: 'Mobile Field Terminal (OTG Host Mode)',
    transport: 'USB-C / OTG',
    vendorId: '0x18d1',
    productId: '0x4ee7',
    serialNumber: 'OTG-DEV-89241A',
    manufacturer: 'Android OTG Endpoint',
    serialInterfaces: ['/dev/ttyUSB0'],
    usbClasses: ['0xFF Vendor Specific (ADB)', '0x06 Still Image (MTP)'],
    storageFormat: 'exFAT (External SD RW)',
    debugBridgeStatus: 'ADB Active (Unauthorized RSA)',
    dmaProtection: 'Disabled / Unverified',
    rawDescriptorLog: `usb 1-1.4: New USB device found, idVendor=18d1, idProduct=4ee7
Product: Mobile Field Terminal
SerialNumber: OTG-DEV-89241A
Interface 0: MTP Storage Mount (/mnt/otg_exfat, rw,exec)
Interface 1: ADB Interface (ff/42/01) - RSA Key Prompt Pending
Warning: USB Restricted Mode disabled on lockscreen`,
  },
  {
    id: 'lightning-capture-dongle',
    deviceName: 'Unlicensed Lightning Diagnostic Adapter',
    transport: 'Lightning',
    vendorId: '0x0000',
    productId: '0x0001',
    serialNumber: 'UNVERIFIED-NO-SN',
    manufacturer: 'Unknown Accessory',
    serialInterfaces: ['iAP2 Raw Serial Pipe', '/dev/cu.usbserial-001'],
    usbClasses: ['0xFF Vendor Specific', '0x02 CDC Serial'],
    storageFormat: 'None',
    debugBridgeStatus: 'JTAG / SWD Exposed',
    dmaProtection: 'Not Applicable',
    rawDescriptorLog: `Accessory: Unknown Lightning Adapter (VID: 0x0000 PID: 0x0001)
Serial: UNVERIFIED-NO-SN
MFi Authentication Coprocessor: FAILED / BYPASSED
Exposed Pins: SWDIO / SWCLK / UART_TX / UART_RX
Active Bridge: iAP2 Diagnostic Tunnel`,
  },
  {
    id: 'verified-fido2-key',
    deviceName: 'YubiKey 5C NFC (FIDO2 / PIV)',
    transport: 'USB-C / OTG',
    vendorId: '0x1050',
    productId: '0x0407',
    serialNumber: 'YUBI-29481022',
    manufacturer: 'Yubico AB',
    serialInterfaces: [],
    usbClasses: ['0x03 HID FIDO U2F (Non-Keyboard)', '0x0B Smart Card (CCID)'],
    storageFormat: 'None',
    debugBridgeStatus: 'Disabled',
    dmaProtection: 'IOMMU Enforced',
    rawDescriptorLog: `Bus 001 Device 004: ID 1050:0407 Yubico.com Yubikey 4/5 OTP+U2F+CCID
iSerial: YUBI-29481022
Interface 0: bInterfaceClass 3 HID (FIDO Usage Page 0xF1D0)
Interface 1: bInterfaceClass 11 Chip/SmartCard
Mass Storage: None | Debug Bridge: Disabled`,
  },
];

const SUSPICIOUS_VENDOR_IDS = new Set(['0x0000', '0xffff', '0x1234', '0xdead', '0xbeef']);
const INVALID_SERIAL_RE = /^(0+|f+|1234.*|none|n\/a|unknown|unavailable|unverified.*)$/i;

export function analyzeHardwareProfile(profile: HardwareDeviceProfile): HardwareFinding[] {
  const findings: HardwareFinding[] = [];
  const vid = profile.vendorId.trim().toLowerCase();
  const serialTrimmed = profile.serialNumber.trim();
  const classesLower = profile.usbClasses.join(' ').toLowerCase();
  const logLower = profile.rawDescriptorLog.toLowerCase();
  const storageLower = profile.storageFormat.toLowerCase();

  // HW-001: BadUSB / Composite HID Keyboard Injection
  const hasMassStorage = classesLower.includes('mass storage') || classesLower.includes('0x08');
  const hasKeyboardHid =
    classesLower.includes('keyboard') ||
    logLower.includes('boot keyboard') ||
    (classesLower.includes('0x03') && !classesLower.includes('fido') && !classesLower.includes('non-keyboard'));

  if (hasKeyboardHid && (hasMassStorage || classesLower.includes('cdc') || SUSPICIOUS_VENDOR_IDS.has(vid))) {
    findings.push({
      id: 'HW-001',
      severity: 'Critical',
      title: 'Composite HID Keystroke Injection Risk (BadUSB)',
      vector: 'USB Interface 0x03 (HID Boot Keyboard)',
      detail:
        'Device enumerates a keyboard HID interface alongside mass storage or serial endpoints. A malicious microcontroller can inject automated OS shell commands immediately upon OTG/USB enumeration.',
      mitigation:
        'Block composite HID+MSC descriptors via USBGuard policy (`reject with-interface one-of { 03:01:01 08:*:* }`) and disable unauthorized HID keyboards on locked terminals.',
    });
  }

  // HW-002: Rogue Debugging Bridge (ADB / JTAG / UART)
  if (profile.debugBridgeStatus !== 'Disabled') {
    const isCriticalDebug =
      profile.debugBridgeStatus === 'ADB Active (Unauthorized RSA)' ||
      profile.debugBridgeStatus === 'JTAG / SWD Exposed' ||
      profile.debugBridgeStatus === 'UART Boot Console Active';

    findings.push({
      id: 'HW-002',
      severity: isCriticalDebug ? 'Critical' : 'High',
      title: `Exposed Hardware Debugging Bridge: ${profile.debugBridgeStatus}`,
      vector: profile.serialInterfaces.length > 0 ? profile.serialInterfaces.join(', ') : 'USB Debug Endpoint',
      detail:
        'Active debugging or raw serial console interfaces allow memory extraction, bootloader tampering, or unauthorized shell access over physical USB/Lightning connections.',
      mitigation:
        'Disable USB debugging (ADB) and JTAG/SWD fuses in production builds; enforce iOS/Android USB Restricted Mode when the device is locked and require signed diagnostic certificates.',
    });
  }

  // HW-003: Unverified or Spoofed Vendor ID / MFi Bypass
  if (SUSPICIOUS_VENDOR_IDS.has(vid) || logLower.includes('mfi authentication coprocessor: failed')) {
    findings.push({
      id: 'HW-003',
      severity: 'High',
      title: 'Unverified Vendor Descriptor or Spoofed VID/PID',
      vector: `VID ${profile.vendorId} / PID ${profile.productId}`,
      detail:
        'Vendor ID matches known placeholder/spoofed ranges or failed accessory cryptographic authentication (MFi/USB-C Authentication). Hardware origin cannot be attested.',
      mitigation:
        'Enforce a strict USB allowlist of signed corporate VID:PID pairs and require USB-C PD cryptographic authentication before enumerating data lanes.',
    });
  }

  // HW-004: Unsafe Writable External Storage Mount
  if (storageLower !== 'none' && storageLower.trim() !== '') {
    const hasUnsafeFlags =
      storageLower.includes('rw') ||
      storageLower.includes('auto-mount') ||
      storageLower.includes('fat32') ||
      storageLower.includes('exfat') ||
      logLower.includes(',exec');

    if (hasUnsafeFlags) {
      findings.push({
        id: 'HW-004',
        severity: 'Medium',
        title: `Writable External Storage Exposure (${profile.storageFormat})`,
        vector: 'USB Mass Storage / OTG Mount',
        detail:
          'Writable FAT32/exFAT filesystems lack POSIX permissions and, if mounted without noexec/nosuid/nodev, enable malicious binary staging or symlink attacks.',
        mitigation:
          'Disable automatic OTG/USB mounting on sensitive hosts or enforce read-only, non-executable mount flags (`mount -o ro,noexec,nosuid,nodev`).',
      });
    }
  }

  // HW-005: Unprotected DMA / Thunderbolt / USB4 Access
  if (profile.dmaProtection === 'Disabled / Unverified') {
    findings.push({
      id: 'HW-005',
      severity: 'High',
      title: 'Unprotected External DMA / Memory Tunneling Surface',
      vector: `${profile.transport} Controller`,
      detail:
        'Without IOMMU / Kernel DMA Protection enforced, external controllers may read or overwrite physical RAM directly during sleep or lockscreen states.',
      mitigation:
        'Enable Kernel DMA Protection (VT-d / IOMMU) in firmware and restrict external PCIe/USB4 tunneling until user authentication succeeds.',
    });
  }

  // HW-006: Missing or Placeholder Hardware Serial Number
  if (!serialTrimmed || INVALID_SERIAL_RE.test(serialTrimmed)) {
    findings.push({
      id: 'HW-006',
      severity: 'Medium',
      title: 'Missing or Placeholder Device Serial Number',
      vector: `iSerial (${serialTrimmed || 'Empty'})`,
      detail:
        'Peripheral reports a zeroed, generic, or absent hardware serial number, preventing reliable device-level allowlisting and audit trail correlation.',
      mitigation:
        'Require unique factory-provisioned hardware serial strings or cryptographic attestation before granting host data/storage access.',
    });
  }

  return findings;
}
