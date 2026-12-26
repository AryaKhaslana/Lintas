use crate::{TransportKind, USB_FALLBACK_DEBOUNCE_MS};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchDecision {
    NoChange,
    SwitchImmediately(TransportKind),
    WaitDebounce { remaining_ms: u64 },
    DeferUntilTransferComplete,
    AbortUsbTransferAndDebounce,
}

/// Enforces PRD v2 Section 5.2 transport rules:
/// - USB always wins over Wireless TLS.
/// - USB unplug waits 2000 ms (`USB_FALLBACK_DEBOUNCE_MS`) before falling back to Wi-Fi TLS.
/// - Active Wi-Fi transfer defers USB promotion until transfer finishes.
/// - Active USB transfer aborts + cleans `.lintas.part` on USB unplug.
#[derive(Debug, Default)]
pub struct UsbFallbackDebouncer {
    usb_unplugged_at: Option<Instant>,
}

impl UsbFallbackDebouncer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_usb_plugged(
        &mut self,
        current: Option<TransportKind>,
        active_transfer: Option<TransportKind>,
    ) -> SwitchDecision {
        // Cancel any pending USB->Wi-Fi fallback if cable reconnected within 2s.
        self.usb_unplugged_at = None;
        if current == Some(TransportKind::Usb) {
            return SwitchDecision::NoChange;
        }
        if active_transfer == Some(TransportKind::WirelessTls) {
            return SwitchDecision::DeferUntilTransferComplete;
        }
        SwitchDecision::SwitchImmediately(TransportKind::Usb)
    }

    pub fn on_usb_unplugged(
        &mut self,
        now: Instant,
        wifi_available: bool,
        active_transfer: Option<TransportKind>,
    ) -> SwitchDecision {
        if !wifi_available {
            self.usb_unplugged_at = None;
            return if active_transfer == Some(TransportKind::Usb) {
                SwitchDecision::AbortUsbTransferAndDebounce
            } else {
                SwitchDecision::NoChange
            };
        }

        let started = *self.usb_unplugged_at.get_or_insert(now);
        let debounce = Duration::from_millis(USB_FALLBACK_DEBOUNCE_MS);
        let elapsed = now.saturating_duration_since(started);

        if active_transfer == Some(TransportKind::Usb) && elapsed.is_zero() {
            return SwitchDecision::AbortUsbTransferAndDebounce;
        }

        if elapsed >= debounce {
            self.usb_unplugged_at = None;
            SwitchDecision::SwitchImmediately(TransportKind::WirelessTls)
        } else {
            let rem = debounce.saturating_sub(elapsed).as_millis() as u64;
            SwitchDecision::WaitDebounce { remaining_ms: rem }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounces_usb_unplug_for_2_seconds_and_cancels_on_reconnect() {
        let mut debouncer = UsbFallbackDebouncer::new();
        let t0 = Instant::now();

        assert_eq!(
            debouncer.on_usb_unplugged(t0, true, None),
            SwitchDecision::WaitDebounce { remaining_ms: 2000 }
        );
        // Still waiting after 1s
        assert_eq!(
            debouncer.on_usb_unplugged(t0 + Duration::from_millis(1000), true, None),
            SwitchDecision::WaitDebounce { remaining_ms: 1000 }
        );
        // Loose cable plugged back in before 2s -> cancel fallback
        assert_eq!(
            debouncer.on_usb_plugged(Some(TransportKind::Usb), None),
            SwitchDecision::NoChange
        );
        // New unplug starts a fresh 2s window
        let t1 = t0 + Duration::from_millis(1500);
        assert_eq!(
            debouncer.on_usb_unplugged(t1, true, None),
            SwitchDecision::WaitDebounce { remaining_ms: 2000 }
        );
        assert_eq!(
            debouncer.on_usb_unplugged(t1 + Duration::from_millis(2000), true, None),
            SwitchDecision::SwitchImmediately(TransportKind::WirelessTls)
        );
    }

    #[test]
    fn protects_active_transfers_during_transport_changes() {
        let mut debouncer = UsbFallbackDebouncer::new();
        assert_eq!(
            debouncer.on_usb_plugged(
                Some(TransportKind::WirelessTls),
                Some(TransportKind::WirelessTls)
            ),
            SwitchDecision::DeferUntilTransferComplete
        );
        let t0 = Instant::now();
        assert_eq!(
            debouncer.on_usb_unplugged(t0, true, Some(TransportKind::Usb)),
            SwitchDecision::AbortUsbTransferAndDebounce
        );
    }
}
