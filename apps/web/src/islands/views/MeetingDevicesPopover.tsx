import { RefreshCw, X } from "lucide-react";
import { type ChangeEvent, useEffect, useRef } from "react";

export interface MeetingDeviceOption {
  deviceId: string;
  label: string;
}

export interface MeetingDevicesState {
  cameras: MeetingDeviceOption[];
  microphones: MeetingDeviceOption[];
  speakers: MeetingDeviceOption[];
  selectedCameraId: string | null;
  selectedMicrophoneId: string | null;
  selectedSpeakerId: string | null;
}

export type MeetingSwitchingDevice = "camera" | "microphone" | "speaker" | null;

export interface MeetingDevicesPopoverProps {
  open: boolean;
  devices: MeetingDevicesState;
  switchingDevice?: MeetingSwitchingDevice;
  onSelectCamera: (deviceId: string) => void;
  onSelectMicrophone: (deviceId: string) => void;
  onSelectSpeaker: (deviceId: string) => void;
  onRefreshDevices: () => void;
  onClose?: () => void;
  id?: string;
}

const SELECT_CLASS =
  "min-h-11 w-full rounded-lg border border-[#2b3644] bg-[#0e141d] px-3 text-base text-[#e7eefb] transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] disabled:cursor-not-allowed disabled:opacity-50 motion-reduce:transition-none md:text-sm";

const OPTION_FALLBACK = "System default";

function toOptions(
  options: MeetingDeviceOption[],
  selectedId: string | null,
): MeetingDeviceOption[] {
  const known = options.length > 0 ? options : [{ deviceId: "default", label: OPTION_FALLBACK }];
  if (!selectedId || known.some((option) => option.deviceId === selectedId)) return known;
  return [...known, { deviceId: selectedId, label: "Current device" }];
}

/**
 * Camera / Microphone / Speaker selector panel that replaces the permanent
 * three-dropdown row that used to live under the call card. Rendered above the
 * dock; closes on Escape or outside pointer-down.
 */
export function MeetingDevicesPopover({
  open,
  devices,
  switchingDevice = null,
  onSelectCamera,
  onSelectMicrophone,
  onSelectSpeaker,
  onRefreshDevices,
  onClose,
  id = "meeting-devices-popover",
}: MeetingDevicesPopoverProps) {
  const panelRef = useRef<HTMLDivElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.stopPropagation();
        onCloseRef.current?.();
      }
    }
    function onPointerDown(event: PointerEvent) {
      const panel = panelRef.current;
      if (!panel) return;
      const target = event.target as Node | null;
      if (target && panel.contains(target)) return;
      // The dock button that toggles this panel handles its own state change.
      if (target instanceof Element && target.closest("[data-devices-toggle]")) return;
      onCloseRef.current?.();
    }
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("pointerdown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("pointerdown", onPointerDown);
    };
  }, [open]);

  if (!open) return null;

  const cameras = toOptions(devices.cameras, devices.selectedCameraId);
  const microphones = toOptions(devices.microphones, devices.selectedMicrophoneId);
  const speakers = toOptions(devices.speakers, devices.selectedSpeakerId);

  return (
    <div
      ref={panelRef}
      id={id}
      role="dialog"
      aria-label="Audio and video devices"
      data-devices-popover
      className="absolute bottom-[calc(100%+0.5rem)] left-0 z-40 w-[min(22rem,calc(100vw-1.5rem))] rounded-2xl border border-[#222c39] bg-[#0b1119]/98 p-3 shadow-2xl shadow-black/60 backdrop-blur-sm"
    >
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-wide text-[#8ba0bd]">
          Devices
        </span>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={onRefreshDevices}
            data-devices-refresh
            className="flex min-h-11 items-center gap-1.5 rounded-lg px-2.5 text-xs font-medium text-[#c6d5ea] transition-colors duration-150 hover:bg-white/10 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
          >
            <RefreshCw className="size-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close device settings"
              className="flex size-11 items-center justify-center rounded-lg text-[#9fb0c9] transition-colors duration-150 hover:bg-white/10 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
            >
              <X className="size-4" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      <div className="space-y-2.5">
        <label className="block space-y-1.5 text-xs font-medium text-[#9fb0c9]">
          <span>Camera</span>
          <select
            data-device-select="camera"
            className={SELECT_CLASS}
            value={devices.selectedCameraId ?? cameras[0]?.deviceId ?? "default"}
            disabled={switchingDevice === "camera"}
            onChange={(event: ChangeEvent<HTMLSelectElement>) => onSelectCamera(event.target.value)}
          >
            {cameras.map((option) => (
              <option key={option.deviceId} value={option.deviceId}>
                {option.label}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1.5 text-xs font-medium text-[#9fb0c9]">
          <span>Microphone</span>
          <select
            data-device-select="microphone"
            className={SELECT_CLASS}
            value={devices.selectedMicrophoneId ?? microphones[0]?.deviceId ?? "default"}
            disabled={switchingDevice === "microphone"}
            onChange={(event: ChangeEvent<HTMLSelectElement>) =>
              onSelectMicrophone(event.target.value)
            }
          >
            {microphones.map((option) => (
              <option key={option.deviceId} value={option.deviceId}>
                {option.label}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1.5 text-xs font-medium text-[#9fb0c9]">
          <span>Speaker output</span>
          <select
            data-device-select="speaker"
            className={SELECT_CLASS}
            value={devices.selectedSpeakerId ?? speakers[0]?.deviceId ?? "default"}
            disabled={switchingDevice === "speaker"}
            onChange={(event: ChangeEvent<HTMLSelectElement>) =>
              onSelectSpeaker(event.target.value)
            }
          >
            {speakers.map((option) => (
              <option key={option.deviceId} value={option.deviceId}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
      </div>
    </div>
  );
}
