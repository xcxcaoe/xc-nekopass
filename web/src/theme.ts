import { computed, ref } from 'vue'

export type ThemeMode = 'auto' | 'light' | 'dark'

const THEME_KEY = 'nekopass-theme-v4'

function readStoredMode(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_KEY)
    if (saved === 'light' || saved === 'dark' || saved === 'auto') {
      return saved
    }
  } catch {
    // ignore storage errors
  }
  return 'auto'
}

export const themeMode = ref<ThemeMode>(readStoredMode())
export const isDark = ref(false)

let mediaQuery: MediaQueryList | undefined
let listenerAttached = false

function resolveDark(mode: ThemeMode): boolean {
  if (mode === 'dark') return true
  if (mode === 'light') return false
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    mediaQuery ??= window.matchMedia('(prefers-color-scheme: dark)')
    return mediaQuery.matches
  }
  return false
}

function applyResolved(mode: ThemeMode) {
  const dark = resolveDark(mode)
  isDark.value = dark
  if (typeof document !== 'undefined') {
    document.documentElement.classList.toggle('dark', dark)
    document.documentElement.dataset.theme = mode
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', dark ? '#101b2d' : '#f4f7fb')
  }
}

export function setThemeMode(mode: ThemeMode) {
  themeMode.value = mode
  try {
    localStorage.setItem(THEME_KEY, mode)
  } catch {
    // ignore storage errors
  }
  applyResolved(mode)
}

export function cycleThemeMode() {
  const next: ThemeMode = themeMode.value === 'auto' ? 'light' : themeMode.value === 'light' ? 'dark' : 'auto'
  setThemeMode(next)
}

export function initTheme() {
  themeMode.value = readStoredMode()
  applyResolved(themeMode.value)
  if (!listenerAttached && typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    mediaQuery ??= window.matchMedia('(prefers-color-scheme: dark)')
    mediaQuery.addEventListener('change', () => {
      if (themeMode.value === 'auto') {
        applyResolved('auto')
      }
    })
    listenerAttached = true
  }
}

export const themeIcon = computed(() =>
  themeMode.value === 'auto' ? 'monitor' : themeMode.value === 'light' ? 'sun' : 'moon'
)

export const themeTitle = computed(() =>
  themeMode.value === 'auto'
    ? '主题：跟随系统（点击切换浅色）'
    : themeMode.value === 'light'
      ? '主题：浅色模式（点击切换深色）'
      : '主题：深色模式（点击跟随系统）'
)
