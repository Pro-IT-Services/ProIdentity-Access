/** What vnc.ts uses of it: docs/API.md there. */
declare module '@novnc/novnc' {
  interface Events { connect: Event; credentialsrequired: CustomEvent<{ types: string[] }>; serververification: Event; securityfailure: Event }
  export default class RFB {
    constructor(target: HTMLElement, url: string)
    scaleViewport: boolean
    background: string
    showDotCursor: boolean
    addEventListener<K extends keyof Events>(type: K, listener: (e: Events[K]) => void): void
    sendCredentials(credentials: { username: string; password: string; target: string }): void
    approveServer(): void
    sendKey(keysym: number, code: string, down: boolean): void
    focus(): void
  }
}
