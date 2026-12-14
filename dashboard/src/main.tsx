import { createRoot } from 'react-dom/client'
import App from './App'
import './dive.css'

if ('scrollRestoration' in history) history.scrollRestoration = 'manual'
createRoot(document.getElementById('root')!).render(<App />)
