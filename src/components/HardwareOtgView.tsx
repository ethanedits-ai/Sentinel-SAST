import { useMemo, useState } from 'react';
import { Cpu, Play, RefreshCw, ShieldCheck, Usb } from 'lucide-react';
import {
  analyzeHardwareProfile,
  HARDWARE_PROFILES,
} from '../security/hardwareScanner';
import { sanitizePlainText } from '../security/validation';
import type { HardwareDeviceProfile } from '../types/sast';
import { SeverityIndicator } from './SeverityIndicator';

interface HardwareOtgViewProps {
  onSendDescriptorToAudit: (profile: HardwareDeviceProfile) => void;
  isScanning: boolean;
}

interface UsbDeviceLike {
  vendorId: number;
  productId: number;
  productName?: string;
  manufacturerName?: string;
  serialNumber?: string;
}

interface NavigatorWithHardware extends Navigator {
  usb?: {
    getDevices: () => Promise<UsbDeviceLike[]>;
    requestDevice: (options: { filters: Array<Record<string, unknown>> }) => Promise<UsbDeviceLike>;
  };
  serial?: {
    getPorts: () => Promise<Array<{ getInfo: () => { usbVendorId?: number; usbProductId?: number } }>>;
  };
}

function formatHexId(num?: number): string {
  if (typeof num !== 'number') return '0x0000';
  return `0x${num.toString(16).padStart(4, '0')}`;
}

export function HardwareOtgView({
  onSendDescriptorToAudit,
  isScanning,
}: HardwareOtgViewProps) {
  const [selectedProfileId, setSelectedProfileId] = useState<string>(
    HARDWARE_PROFILES[0].id
  );
  const [profile, setProfile] = useState<HardwareDeviceProfile>(() => ({
    ...HARDWARE_PROFILES[0],
  }));
  const [liveUsbStatus, setLiveUsbStatus] = useState<string | null>(null);
  const [liveUsbCount, setLiveUsbCount] = useState<number>(0);

  const findings = useMemo(() => analyzeHardwareProfile(profile), [profile]);

  const handleSelectProfile = (id: string) => {
    setSelectedProfileId(id);
    const match = HARDWARE_PROFILES.find((p) => p.id === id);
    if (match) {
      setProfile({ ...match });
    }
  };

  const handleProbeWebUsb = async () => {
    const nav = navigator as NavigatorWithHardware;
    if (!nav.usb) {
      setLiveUsbStatus(
        'WebUSB is unavailable in this browser or sandboxed iframe. Use the descriptor simulator below to audit USB/OTG hardware metadata.'
      );
      return;
    }
    try {
      const existing = await nav.usb.getDevices();
      const serialPorts = nav.serial ? await nav.serial.getPorts() : [];
      setLiveUsbCount(existing.length + serialPorts.length);

      let targetDevice = existing[0];
      if (!targetDevice) {
        targetDevice = await nav.usb.requestDevice({ filters: [] });
      }

      if (targetDevice) {
        const vid = formatHexId(targetDevice.vendorId);
        const pid = formatHexId(targetDevice.productId);
        const name = sanitizePlainText(targetDevice.productName || 'Connected USB Device', 120);
        const mfg = sanitizePlainText(targetDevice.manufacturerName || 'Unknown Vendor', 120);
        const serialNum = sanitizePlainText(targetDevice.serialNumber || 'Unavailable', 80);

        setSelectedProfileId('live-webusb');
        setProfile({
          id: 'live-webusb',
          deviceName: name,
          transport: 'USB-C / OTG',
          vendorId: vid,
          productId: pid,
          serialNumber: serialNum,
          manufacturer: mfg,
          serialInterfaces: serialPorts.map((_, idx) => `WebSerial Port #${idx + 1}`),
          usbClasses: ['0x00 Live WebUSB Descriptor'],
          storageFormat: 'Inspect Host OS Mount Policy',
          debugBridgeStatus: 'Disabled',
          dmaProtection: 'IOMMU Enforced',
          rawDescriptorLog: `Live WebUSB Enumeration:\nProduct: ${name}\nManufacturer: ${mfg}\nVID: ${vid} PID: ${pid}\nSerial: ${serialNum}\nAuthorized Serial Ports: ${serialPorts.length}`,
        });
        setLiveUsbStatus(`Enumerated live USB device ${name} (${vid}:${pid}).`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'USB enumeration cancelled or blocked by policy.';
      setLiveUsbStatus(msg);
    }
  };

  return (
    <div className="flex-1 min-h-0 tab-scroll-container bg-transparent p-4 sm:p-6 lg:p-8 max-w-full">
      <div className="max-w-6xl mx-auto space-y-6 min-w-0 w-full">
        {/* Header */}
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div className="min-w-0">
            <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
              Hardware & Cable Security Inspection
            </h1>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 max-w-2xl leading-relaxed">
              Review connected USB, Lightning, and OTG hardware metadata—including plug types,
              serial numbers, storage setups, and diagnostic bridges—to spot unauthorized devices
              or BadUSB injection vectors.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleProbeWebUsb}
              className="inline-flex items-center gap-1.5 px-3 py-2 min-h-[40px] text-xs font-medium border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Usb className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Probe Browser USB ({liveUsbCount})</span>
            </button>

            <button
              type="button"
              disabled={isScanning}
              onClick={() => onSendDescriptorToAudit(profile)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 min-h-[40px] text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Run Deep Hardware Audit</span>
            </button>
          </div>
        </div>

        {liveUsbStatus && (
          <div className="px-4 py-2.5 text-xs border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md text-slate-700 dark:text-slate-300">
            {liveUsbStatus}
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 min-w-0 max-w-full">
          {/* Left: Device Descriptor Inspector / Simulator */}
          <section className="lg:col-span-6 bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-5 space-y-4 min-w-0 max-w-full">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-slate-500" aria-hidden="true" />
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Peripheral & Bus Descriptor
                </h2>
              </div>

              <select
                aria-label="Select hardware device simulation profile"
                value={selectedProfileId}
                onChange={(e) => handleSelectProfile(e.target.value)}
                className="px-2.5 py-1.5 text-base bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 max-w-full"
              >
                {HARDWARE_PROFILES.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.deviceName}
                  </option>
                ))}
                {selectedProfileId === 'live-webusb' && (
                  <option value="live-webusb">Live WebUSB: {profile.deviceName}</option>
                )}
              </select>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <label className="space-y-1">
                <span className="font-medium text-slate-700 dark:text-slate-300">Device Name</span>
                <input
                  type="text"
                  value={profile.deviceName}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      deviceName: sanitizePlainText(e.target.value, 120),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Plug / Cable Type
                </span>
                <select
                  value={profile.transport}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      transport: e.target.value as HardwareDeviceProfile['transport'],
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                >
                  <option value="USB-C / OTG">USB-C / OTG</option>
                  <option value="USB-A">USB-A</option>
                  <option value="Lightning">Lightning</option>
                  <option value="Thunderbolt / USB4">Thunderbolt / USB4</option>
                </select>
              </label>

              <label className="space-y-1">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Device Serial Number
                </span>
                <input
                  type="text"
                  value={profile.serialNumber}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      serialNumber: sanitizePlainText(e.target.value, 80),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Storage Setup / Mount Format
                </span>
                <input
                  type="text"
                  value={profile.storageFormat}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      storageFormat: sanitizePlainText(e.target.value, 80),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Vendor ID (VID)
                </span>
                <input
                  type="text"
                  value={profile.vendorId}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      vendorId: sanitizePlainText(e.target.value, 16),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Product ID (PID)
                </span>
                <input
                  type="text"
                  value={profile.productId}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      productId: sanitizePlainText(e.target.value, 16),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1 sm:col-span-2">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Diagnostic / Debugging Bridge Status
                </span>
                <select
                  value={profile.debugBridgeStatus}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      debugBridgeStatus: e.target
                        .value as HardwareDeviceProfile['debugBridgeStatus'],
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                >
                  <option value="Disabled">Disabled</option>
                  <option value="ADB Active (Unauthorized RSA)">
                    ADB Active (Unauthorized RSA)
                  </option>
                  <option value="ADB Active (Authorized)">ADB Active (Authorized)</option>
                  <option value="JTAG / SWD Exposed">JTAG / SWD Exposed</option>
                  <option value="UART Boot Console Active">UART Boot Console Active</option>
                </select>
              </label>

              <label className="space-y-1 sm:col-span-2">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Serial / Diagnostic Ports (comma-separated)
                </span>
                <input
                  type="text"
                  value={profile.serialInterfaces.join(', ')}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      serialInterfaces: e.target.value
                        .split(',')
                        .map((item) => item.trim())
                        .filter(Boolean),
                    }))
                  }
                  placeholder="e.g. /dev/ttyACM0, iAP2 Raw Serial Pipe"
                  className="w-full px-2.5 py-1.5 text-base font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1 sm:col-span-2">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Enumerated USB Interfaces (comma-separated)
                </span>
                <input
                  type="text"
                  value={profile.usbClasses.join(', ')}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      usbClasses: e.target.value
                        .split(',')
                        .map((item) => item.trim())
                        .filter(Boolean),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="space-y-1 sm:col-span-2">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  DMA / Kernel Tunneling Protection
                </span>
                <select
                  value={profile.dmaProtection}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      dmaProtection: e.target.value as HardwareDeviceProfile['dmaProtection'],
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-base bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                >
                  <option value="IOMMU Enforced">IOMMU Enforced</option>
                  <option value="Disabled / Unverified">Disabled / Unverified</option>
                  <option value="Not Applicable">Not Applicable</option>
                </select>
              </label>

              <label className="space-y-1 sm:col-span-2">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Raw Descriptor / Bus Log (`lsusb` / `dmesg` / `iAP2`)
                </span>
                <textarea
                  rows={7}
                  value={profile.rawDescriptorLog}
                  onChange={(e) =>
                    setProfile((prev) => ({
                      ...prev,
                      rawDescriptorLog: e.target.value,
                    }))
                  }
                  spellCheck={false}
                  className="w-full p-3 font-mono text-base leading-6 bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100 whitespace-pre-wrap break-words"
                />
              </label>
            </div>
          </section>

          {/* Right: Hardware Threat Assessment */}
          <section className="lg:col-span-6 bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-5 space-y-4 min-w-0 max-w-full">
            <div className="flex items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Hardware Attack Surface Scan
              </h2>
              <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {findings.length} risk(s) detected
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pb-3 border-b border-slate-200 dark:border-slate-800 text-xs">
              <div>
                <div className="text-slate-500 dark:text-slate-400">Plug Type · VID:PID</div>
                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums break-words">
                  {profile.transport} · {profile.vendorId}:{profile.productId}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Device Serial Number</div>
                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums break-all">
                  {profile.serialNumber || 'Missing'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Storage Setup</div>
                <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-words">
                  {profile.storageFormat || 'None'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Serial / Debug Ports</div>
                <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-words">
                  {profile.serialInterfaces.length > 0
                    ? profile.serialInterfaces.join(', ')
                    : 'None'}
                </div>
              </div>
            </div>

            {findings.length === 0 ? (
              <div className="p-5 border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/40 dark:bg-emerald-950/20 rounded-md space-y-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>Baseline Passed: Zero Unauthorized Hardware Vectors Detected</span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  No composite HID keyboard injection, active debug bridges, unsafe writable mounts,
                  or unprotected DMA surfaces were observed for {profile.deviceName}.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {findings.map((finding) => (
                  <div key={finding.id} className="py-4 first:pt-0 last:pb-0 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <SeverityIndicator severity={finding.severity} />
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {finding.id} · {finding.vector}
                      </span>
                    </div>
                    <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {finding.title}
                    </h3>
                    <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                      {finding.detail}
                    </p>
                    <div className="p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs text-slate-700 dark:text-slate-300 leading-relaxed break-words">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        Hardening Action:{' '}
                      </span>
                      {finding.mitigation}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Edit any field to re-evaluate rules instantaneously.
              </span>
              <button
                type="button"
                onClick={() => handleSelectProfile(HARDWARE_PROFILES[0].id)}
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3 h-3" aria-hidden="true" />
                <span>Reset Profile</span>
              </button>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
