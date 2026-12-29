(() => {
  delete window.chrome?.webview // nobody listens to it, and a page needn't know in whose window it is
  // Taken before the page can change them.
  const Watcher = MutationObserver, set = CSSStyleDeclaration.prototype.setProperty, get = Element.prototype.getAttribute
  const hide = field => { if (field.style) set.call(field.style, '-webkit-text-security', 'disc', 'important') }
  const style = new CSSStyleSheet()
  style.replaceSync('input::-ms-reveal { display: none !important }') // the browser's own eye
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, style]
  const known = new WeakSet()
  const look = field => { if (known.has(field) || get.call(field, 'type')?.toLowerCase() === 'password') { known.add(field); hide(field) } }
  const see = node => {
    if (node.nodeType !== 1) return
    if (node.localName === 'input') look(node)
    for (const field of node.querySelectorAll?.('input') ?? []) look(field)
  }
  const watcher = new Watcher(all => {
    for (const m of all) {
      if (m.type === 'childList') m.addedNodes.forEach(see)
      else if (m.target.localName === 'input') {
        if (m.attributeName === 'type' && m.oldValue?.toLowerCase() === 'password') known.add(m.target)
        if (m.attributeName !== 'style' || known.has(m.target) && m.target.style.webkitTextSecurity !== 'disc') look(m.target)
      }
    }
  })
  const watch = root => watcher.observe(root, { subtree: true, childList: true, attributes: true, attributeOldValue: true, attributeFilter: ['type', 'style'] })
  watch(document)
  const attach = Element.prototype.attachShadow // newer pages have parts of their own, into which nobody sees from outside
  Element.prototype.attachShadow = function (how) { const root = attach.call(this, how); root.adoptedStyleSheets = [style]; watch(root); return root }
})()
