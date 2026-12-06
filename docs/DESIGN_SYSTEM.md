# 03 | Design system

Premium hybrid: enterprise professionalism, developer-tool simplicity and cybersecurity aesthetics. Working brand Sentinel AI, tagline Detect. Understand. Respond. Shield/waveform concept, original assets only; name clearance pending. No neon hacker imagery, false testimonials, trust badges or invented metrics. Public hero explains application-aware monitoring, evidence and controlled response; product demo labelled synthetic. Theme system light/dark/system, persistent preference with no theme flash.

| Token | Dark | Light |
|---|---|---|
| canvas | #0B1118 | #F5F7FA |
| sidebar | #101923 | #FFFFFF |
| surface | #131D28 | #FFFFFF |
| elevated | #1B2835 | #EDF2F7 |
| border | #304050 | #CBD5E1 |
| primary text | #E7EDF4 | #142033 |
| muted | #9BAEBE | #526174 |
| brand | #2DD4BF | #0F766E |
| critical | #F87171 | #B91C1C |
| high | #FB923C | #C2410C |
| medium | #FBBF24 | #92400E |
| low | #60A5FA | #1D4ED8 |
| verified healthy | #4ADE80 | #166534 |
| unknown | #94A3B8 | #475569 |

Contrast validate actual foreground/background and focus/disabled states; never rely on colour alone. Inter UI, Space Grotesk marketing, JetBrains Mono logs/IDs, self-host licensed fonts or system fallback. Marketing H1 48–64px, page 24–28, section 18–20, body 14–16, table 13–14, metadata 12; tabular numbers. Spacing base4: 4,8,12,16,20,24,32,40,48,64; radius buttons6–8/cards8–12/modal12; header60/sidebar248/collapsed64; row44 compact36; mobile targets preferably44×44. Subtle 120–200ms transitions and reduced-motion support.

Next/React, Tailwind semantic CSS variables, shadcn/Radix, Lucide, TanStack Query/Table/Virtual, React Hook Form/Zod, ECharts, next-themes, Shiki, MDX, date-fns, Sonner. Use React local state before Zustand. No direct UI business rules or fake data. Reusable shell, tabs, breadcrumbs, forms, button variants, card/stat, tables, time filters, charts accessible data summary, modal/drawer, toast/banner, skeleton/empty/error, severity and status labels, evidence citation/timeline, log viewer, AI report/copilot, approval panel, onboarding, quotas and health. Separate incident severity, workflow state, integration health, AI status and response outcome. Display data freshness/coverage everywhere meaningful. Secrets masked once, no public cache.

Responsive: 320–479 single column; 480–767 flexible cards; 768–1023 collapsed nav; 1024–1279 adaptive desktop; 1280–1535 full sidebar; >=1536 expanded panes. No page-wide horizontal scroll except deliberate complex data region with accessible alternative. Support keyboard, labels, focus, reduced motion, contrast >=4.5:1 normal text / >=3:1 large and applicable graphics. Test at 320,375, tablet, representative desktop; component preview for variants instead of repeated manual checks. Marketing metadata/indexing; private pages no indexing. LCP <=2.5s, INP <=200ms, CLS <=0.1 targets under defined conditions, not claims. Reuse tokens; do not overbuild Storybook until preview needed.
