import { createApp, type Component } from 'vue'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
import 'element-plus/theme-chalk/dark/css-vars.css'
import './style.css'
import {loadSite} from './site'
import { initTheme, setThemeMode } from './theme'

export function applyTheme(dark: boolean) {
 setThemeMode(dark ? 'dark' : 'light')
}
export function mount(component: Component, props: Record<string, unknown> = {}) {
 initTheme()
 window.addEventListener('pageshow', e => { if (e.persisted) location.reload() })
 createApp(component, props).use(ElementPlus).mount('#app')
 void loadSite()
}
