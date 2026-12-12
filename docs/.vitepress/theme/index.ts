import DefaultTheme from 'vitepress/theme'
import type { Theme } from 'vitepress'
import AirlockFigure from './components/AirlockFigure.vue'
import SetupPicker from './components/SetupPicker.vue'
import './custom.css'

export default {
  extends: DefaultTheme,
  enhanceApp({ app }) {
    app.component('AirlockFigure', AirlockFigure)
    app.component('SetupPicker', SetupPicker)
  },
} satisfies Theme
