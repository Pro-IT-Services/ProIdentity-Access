import { BrowserOpenURL } from '../../wailsjs/runtime/runtime'

/** The guide opens in the person's browser, and only when somebody clicks. The app itself loads nothing from there. */
export const openWiki = () => BrowserOpenURL('https://access.proidentity.cloud/wiki/')
