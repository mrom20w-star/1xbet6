import { createRoot } from 'react-dom/client';
import { registerSW } from 'virtual:pwa-register';
import App from './App.tsx';
import './index.css';
import { initAntiTamper } from './utils/antiTamper';

initAntiTamper();
registerSW({ immediate: true });

createRoot(document.getElementById('root')!).render(<App />);
