// Vue « Plus » (mobile) : accès aux sections secondaires.
import { h } from '../ui/dom.js';
import { icon } from '../ui/icons.js';

const ITEMS = [
  { href: '#/commands', icon: 'terminal', title: 'Commandes', text: 'Snippets, multi-hôtes, routines' },
  { href: '#/compare', icon: 'search', title: 'Comparer', text: 'Un fichier de configuration sur 2 à 5 hôtes' },
  { href: '#/admin', icon: 'settings', title: 'Admin', text: 'Services, journal système, pare-feu, mises à jour' },
  { href: '#/playbooks', icon: 'play', title: 'Playbooks', text: 'Scripts lancés sur vos hôtes (désactivés par défaut)' },
  { href: '#/posture', icon: 'shield', title: 'Conformité', text: 'Score de sécurité des hôtes, corrections, mises à jour' },
  { href: '#/agents', icon: 'server', title: 'Agents', text: 'Installer et surveiller les agents Corvus' },
  { href: '#/rewind', icon: 'history', title: 'Rembobiner', text: 'Revenir à un état antérieur des fichiers (agent requis)' },
  { href: '#/xray', icon: 'activity', title: 'Radiographie', text: 'Processus, connexions, lignée des commandes (agent requis)' },
  { href: '#/journal', icon: 'journal', title: 'Journal', text: 'Historique des connexions' },
  { href: '#/recordings', icon: 'history', title: 'Enregistrements', text: 'Revoir les sessions de terminal' },
  { href: '#/proxy', icon: 'link', title: 'Services web', text: 'Ouvrir un service privé du tailnet' },
  { href: '#/settings', icon: 'settings', title: 'Réglages', text: 'Terminal, notifications, session' },
];

export default {
  mount(el) {
    el.appendChild(h('nav', { 'aria-label': 'Sections secondaires' }, h('ul', { class: 'list' }, ITEMS.map((it) => h('li', null,
      h('a', { class: 'list-item clickable list-button', href: it.href },
        h('span', { class: 'host-icon' }, icon(it.icon)),
        h('span', { class: 'grow' }, h('div', { class: 'host-name' }, it.title), h('div', { class: 'dim' }, it.text)),
        icon('chevronRight', { size: 20 })))))));
  },
};
