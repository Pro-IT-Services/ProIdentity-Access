import { create } from 'zustand'

/**
 * Whether the account-setup wizard is showing. A server that requires 2FA
 * gives a new or admin-reset account a session that can only set itself up;
 * the wizard opens when sign-in says so, when any call fails with
 * "setup_required", or on the Go side's "auth.setup_required" event.
 */
interface AccountSetupStore {
  open: boolean
  openWizard: () => void
  close: () => void
}

export const useAccountSetupStore = create<AccountSetupStore>((set) => ({
  open: false,
  openWizard: () => set({ open: true }),
  close: () => set({ open: false }),
}))
