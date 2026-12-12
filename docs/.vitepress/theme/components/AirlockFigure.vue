<!--
  The README example drawn as a boundary: what stays on your machine, what leaves it.
  Same figure as on matinfo.tech (website: src/components/figures/AirlockFigure.astro),
  with the VitePress colours so it follows the light and dark themes.
-->
<template>
  <figure class="airlock">
    <div class="zones">
      <div class="machine">
        <p class="zone mono">Your machine</p>
        <p class="line">
          <span class="mono step">You write</span>
          <span class="text">Contact <mark>John Smith</mark> at <mark>john@example.com</mark></span>
        </p>
        <p class="line">
          <span class="mono step">Sent</span>
          <span class="text">
            Contact <span class="token mono">&lt;PERSON_482913&gt;</span> at
            <span class="token mono">&lt;EMAIL_ADDRESS_093117&gt;</span>
          </span>
        </p>
      </div>
      <div class="wire" aria-hidden="true">
        <span class="out"></span>
        <span class="back"></span>
      </div>
      <div class="provider">
        <p class="zone mono">AI tool</p>
        <p>Sees the placeholders only.</p>
      </div>
    </div>
    <figcaption>
      Personal data is swapped for placeholders before the request leaves your machine. In the reply, the
      placeholders turn back into the originals, on your machine.
    </figcaption>
  </figure>
</template>

<style scoped>
.airlock {
  --airlock-accent: var(--vp-c-brand-1);
  --airlock-soft: var(--vp-c-text-2);
  --airlock-rule: var(--vp-c-divider);
  --airlock-box: var(--vp-c-border);
  container-type: inline-size;
  margin: 24px 0;
}
.airlock p {
  margin: 0;
  line-height: 1.6;
}
.mono {
  font-family: var(--vp-font-family-mono);
  font-size: 0.875em;
}

.zones {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 4.5rem minmax(8rem, 12rem);
  align-items: stretch;
}
.airlock .zone {
  margin-bottom: 1rem;
  color: var(--airlock-soft);
}

/* The boundary of the machine is drawn dashed, as an envelope on a schematic. */
.machine {
  padding: 1.25rem 1.5rem 1.4rem;
  border: 1.5px dashed var(--airlock-accent);
}
.line {
  display: grid;
  grid-template-columns: 5.5rem minmax(0, 1fr);
  gap: 1rem;
  align-items: baseline;
}
.line + .line {
  margin-top: 0.75rem;
  padding-top: 0.75rem;
  border-top: 1px solid var(--airlock-rule);
}
.step {
  color: var(--airlock-soft);
}
.text {
  overflow-wrap: anywhere;
}
mark {
  background: none;
  color: inherit;
  text-decoration: underline wavy var(--airlock-accent);
  text-decoration-thickness: 1px;
  text-underline-offset: 0.25em;
}
.token {
  display: inline-block;
  white-space: nowrap;
  padding: 0 0.3rem;
  border: 1px solid var(--airlock-accent);
  color: var(--airlock-accent);
}

.wire {
  display: grid;
  align-content: center;
  gap: 1.25rem;
  padding-inline: 0.4rem;
}
.wire span {
  position: relative;
  height: 2px;
  background: var(--airlock-soft);
}
.wire span::after {
  content: '';
  position: absolute;
  top: -4px;
  border-block: 5px solid transparent;
}
.out::after {
  right: -1px;
  border-left: 8px solid var(--airlock-soft);
}
.back::after {
  left: -1px;
  border-right: 8px solid var(--airlock-soft);
}

.provider {
  padding: 1.25rem 1.25rem 1.4rem;
  border: 1.5px solid var(--airlock-box);
  color: var(--airlock-soft);
}

figcaption {
  margin-top: 1rem;
  color: var(--airlock-soft);
  font-size: 0.9375rem;
  line-height: 1.6;
}

/* Narrow column (phone, or the docs column beside the sidebar): stack the two zones. */
@container (max-width: 640px) {
  .zones {
    grid-template-columns: 1fr;
  }
  .wire {
    grid-template-columns: auto auto;
    align-content: stretch;
    justify-content: center;
    gap: 1.5rem;
    height: 3rem;
    padding: 0;
  }
  .wire span {
    width: 2px;
    height: 100%;
  }
  .wire span::after {
    left: -4px;
    right: auto;
    border-inline: 5px solid transparent;
  }
  .wire .out::after {
    top: auto;
    bottom: -1px;
    border-top: 8px solid var(--airlock-soft);
    border-bottom: 0;
  }
  .wire .back::after {
    top: -1px;
    border-top: 0;
    border-bottom: 8px solid var(--airlock-soft);
  }
  .line {
    grid-template-columns: 1fr;
    gap: 0.15rem;
  }
}
</style>
