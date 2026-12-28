import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import { createApp, ref, h, withDirectives, vModelText } from 'vue';
const e = React.createElement;
function Login() {
  const [u, setU] = useState('');
  const [p, setP] = useState('');
  const [n, setN] = useState(0);
  window.reactState = () => ({ u, p, n });
  return e('form', { id: 'react' },
    e('input', { id: 'ru', value: u, onChange: (x) => setU(x.target.value) }),
    e('input', { id: 'rp', type: 'password', value: p, onChange: (x) => setP(x.target.value) }),
    e('button', { id: 'rerender', type: 'button', onClick: () => setN(n + 1) }, 'again ' + n));
}
createRoot(document.getElementById('react-root')).render(e(Login));
createApp({
  setup() {
    const u = ref(''), p = ref(''), n = ref(0);
    window.vueState = () => ({ u: u.value, p: p.value, n: n.value });
    window.vueAgain = () => { n.value++; };
    const input = (id, type, r, lazy) => withDirectives(
      h('input', { id, type, 'onUpdate:modelValue': (v) => { r.value = v; } }), [[vModelText, r.value, '', lazy ? { lazy: true } : {}]]);
    // password uses v-model.lazy, which listens to change instead of input
    return () => h('form', { id: 'vue' }, [input('vu', 'text', u, false), input('vp', 'password', p, true), String(n.value)]);
  },
}).mount('#vue-root');
