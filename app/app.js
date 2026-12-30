import { App } from '@tinyhttp/app'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const app = new App()
const root = fileURLToPath(new URL('.', import.meta.url))
const uploads = resolve(root, 'uploads')

app.get('/vuln-sendfile', (req, res) => {
  const file = req.query.file || 'hello.txt'
  return res.sendFile(`${uploads}/${file}`)
})

app.listen(3210, () => {
  console.log('CVE-2026-85722 PoC listening on http://127.0.0.1:3210')
})
