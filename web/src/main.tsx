import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './app'
import { installOpenGuard } from './lib/open-guard'
import './styles/global.css'

// 必须在渲染之前：终端里的 OSC 8 链接会走 window.open
installOpenGuard()

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
