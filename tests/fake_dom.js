// A small DOM for the tests that run the frontend in node (vm contexts).
//
// The pages build their lists and their controls as DOM nodes (CertMate.el,
// replaceChildren), so a harness needs elements that hold children and
// attributes and say what they hold. This is that much and no more: no
// layout, no events beyond a list of listeners, selectors of one compound
// part (tag, #id, .class, [attr], [attr="v"], [attr^="v"]) and lists of them.
//
// Reading innerHTML serializes the children the way a browser does (text and
// attribute values escaped), so an assertion that reads markup keeps working.
// Writing innerHTML keeps the string as it is: a harness that reads back what
// a page wrote as markup gets that markup back.
//
// A harness requires this file, makes a document with createDocument, and
// gives its CertMate stub the real builders of certmate.js with
// builders(document).

'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

function escapeText(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/\u00a0/g, '&nbsp;');
}
function escapeAttr(value) {
  return String(value).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/\u00a0/g, '&nbsp;');
}
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source',
  'track', 'wbr']);

class FakeNode {
  constructor(nodeType, ownerDocument) {
    this.nodeType = nodeType;
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
  }
  get firstChild() { return this.childNodes[0] || null; }
  get children() { return this.childNodes.filter((node) => node.nodeType === 1); }
  hasChildNodes() { return this.childNodes.length > 0; }
  _adopt(node) {
    if (node.nodeType === 11) {
      const moved = node.childNodes.slice();
      node.childNodes = [];
      moved.forEach((child) => { child.parentNode = null; });
      return moved;
    }
    if (node.parentNode) node.parentNode.removeChild(node);
    return [node];
  }
  _toNode(child) {
    if (child && typeof child === 'object' && child.nodeType) return child;
    return this.ownerDocument.createTextNode(String(child));
  }
  appendChild(node) {
    this._adopt(node).forEach((child) => {
      child.parentNode = this;
      this.childNodes.push(child);
    });
    return node;
  }
  append(...nodes) { nodes.forEach((node) => this.appendChild(this._toNode(node))); }
  insertBefore(node, ref) {
    if (!ref) return this.appendChild(node);
    const adopted = this._adopt(node);
    const at = this.childNodes.indexOf(ref);
    adopted.forEach((child) => { child.parentNode = this; });
    this.childNodes.splice(at < 0 ? this.childNodes.length : at, 0, ...adopted);
    return node;
  }
  removeChild(node) {
    const at = this.childNodes.indexOf(node);
    if (at >= 0) this.childNodes.splice(at, 1);
    node.parentNode = null;
    return node;
  }
  replaceChildren(...nodes) {
    this.childNodes.forEach((child) => { child.parentNode = null; });
    this.childNodes = [];
    this.append(...nodes);
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  replaceWith(...nodes) {
    const parent = this.parentNode;
    if (!parent) return;
    const frag = this.ownerDocument.createDocumentFragment();
    frag.append(...nodes);
    parent.insertBefore(frag, this);
    parent.removeChild(this);
  }
  contains(node) {
    for (let at = node; at; at = at.parentNode) {
      if (at === this) return true;
    }
    return false;
  }
  get textContent() {
    if (this.nodeType === 3) return this.data;
    return this.childNodes.map((node) => node.textContent).join('');
  }
  set textContent(value) {
    if (this.nodeType === 3) {
      this.data = String(value);
      return;
    }
    this.replaceChildren();
    if (value !== '' && value != null) this.appendChild(this.ownerDocument.createTextNode(String(value)));
  }
  _descendants(out) {
    this.childNodes.filter((node) => node.nodeType === 1).forEach((element) => {
      out.push(element);
      element._descendants(out);
    });
    return out;
  }
  querySelectorAll(selector) {
    const parts = selector.split(',').map((part) => part.trim());
    return this._descendants([]).filter((element) => parts.some((part) => element._matchesOne(part)));
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  getElementById(id) { return this._descendants([]).find((element) => element.getAttribute('id') === id) || null; }
}

class FakeText extends FakeNode {
  constructor(data, doc) {
    super(3, doc);
    this.data = String(data);
  }
  get nodeValue() { return this.data; }
  cloneNode() { return new FakeText(this.data, this.ownerDocument); }
  get outerHTML() { return escapeText(this.data); }
}

// What a harness wrote as markup: kept verbatim, read back verbatim.
class FakeMarkup extends FakeNode {
  constructor(html, doc) {
    super(3, doc);
    this.html = String(html);
  }
  get data() { return this.html.replace(/<[^>]*>/g, ''); }
  set data(value) { this.html = escapeText(value); }
  cloneNode() { return new FakeMarkup(this.html, this.ownerDocument); }
  get outerHTML() { return this.html; }
}

class FakeFragment extends FakeNode {
  constructor(doc) { super(11, doc); }
  cloneNode(deep) {
    const copy = new FakeFragment(this.ownerDocument);
    if (deep) this.childNodes.forEach((node) => copy.appendChild(node.cloneNode(true)));
    return copy;
  }
}

class FakeElement extends FakeNode {
  constructor(tag, doc) {
    super(1, doc);
    this.tagName = String(tag).toUpperCase();
    this.nodeName = this.tagName;
    this.localName = String(tag).toLowerCase();
    this.attributes = new Map();
    this.style = {};
    this.listeners = {};
    const self = this;
    this.classList = {
      _list() { return (self.getAttribute('class') || '').split(/\s+/).filter(Boolean); },
      _set(list) { self.setAttribute('class', list.join(' ')); },
      contains(name) { return this._list().includes(name); },
      add(...names) {
        const list = this._list();
        names.filter((name) => !list.includes(name)).forEach((name) => list.push(name));
        this._set(list);
      },
      remove(...names) { this._set(this._list().filter((name) => !names.includes(name))); },
      toggle(name, force) {
        const on = force === undefined ? !this.contains(name) : !!force;
        if (on) this.add(name);
        else this.remove(name);
        return on;
      },
    };
    this.dataset = new Proxy({}, {
      get(_, key) {
        if (typeof key !== 'string') return undefined;
        const value = self.getAttribute('data-' + key.replace(/[A-Z]/g, (upper) => '-' + upper.toLowerCase()));
        return value === null ? undefined : value;
      },
      set(_, key, value) {
        self.setAttribute('data-' + key.replace(/[A-Z]/g, (upper) => '-' + upper.toLowerCase()), value);
        return true;
      },
    });
  }
  setAttribute(name, value) { this.attributes.set(String(name).toLowerCase(), String(value)); }
  getAttribute(name) {
    const value = this.attributes.get(String(name).toLowerCase());
    return value === undefined ? null : value;
  }
  hasAttribute(name) { return this.attributes.has(String(name).toLowerCase()); }
  removeAttribute(name) { this.attributes.delete(String(name).toLowerCase()); }
  get id() { return this.getAttribute('id') || ''; }
  set id(value) { this.setAttribute('id', value); }
  get className() { return this.getAttribute('class') || ''; }
  set className(value) { this.setAttribute('class', value); }
  get title() { return this.getAttribute('title') || ''; }
  set title(value) { this.setAttribute('title', value); }
  addEventListener(type, fn) {
    this.listeners[type] = this.listeners[type] || [];
    this.listeners[type].push(fn);
  }
  removeEventListener(type, fn) {
    this.listeners[type] = (this.listeners[type] || []).filter((listener) => listener !== fn);
  }
  dispatchEvent(event) {
    (this.listeners[event.type] || []).forEach((fn) => fn.call(this, event));
    return true;
  }
  focus() { /* no focus to move without a layout */ }
  scrollIntoView() { /* no layout: nothing scrolls */ }
  getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; }
  matches(selector) { return selector.split(',').some((part) => this._matchesOne(part.trim())); }
  _matchesOne(part) {
    // One compound selector, as a run of these pieces: a tag name, #id,
    // .class, [attr], or [attr="v"] with =, ^=, $= or *= (quotes optional).
    const piece = /^([a-zA-Z][\w-]*)|#([\w-]+)|\.([\w:/[\]-]+)|\[([\w-]+)(?:([\^$*]?=)"?([^"\]]*)"?)?\]/g;
    if (part.replace(piece, '').trim()) return false;
    piece.lastIndex = 0;
    let found;
    while ((found = piece.exec(part))) {
      const [, tag, id, className, attribute, operator, expected] = found;
      if (tag && this.localName !== tag.toLowerCase()) return false;
      if (id && this.id !== id) return false;
      if (className && !this.classList.contains(className)) return false;
      if (attribute && !this._attributeMatches(attribute, operator, expected)) return false;
    }
    return true;
  }
  _attributeMatches(attribute, operator, expected) {
    const value = this.getAttribute(attribute);
    if (value === null) return false;
    if (operator === '=') return value === expected;
    if (operator === '^=') return value.startsWith(expected);
    if (operator === '$=') return value.endsWith(expected);
    if (operator === '*=') return value.includes(expected);
    return true;
  }
  get innerHTML() { return this.childNodes.map((node) => node.outerHTML).join(''); }
  set innerHTML(html) {
    this.replaceChildren();
    if (html !== '' && html != null) this.appendChild(new FakeMarkup(html, this.ownerDocument));
  }
  get outerHTML() {
    const attrs = [...this.attributes].map(([name, value]) => ' ' + name + '="' + escapeAttr(value) + '"').join('');
    if (VOID.has(this.localName)) return '<' + this.localName + attrs + '>';
    return '<' + this.localName + attrs + '>' + this.innerHTML + '</' + this.localName + '>';
  }
  cloneNode(deep) {
    const copy = new FakeElement(this.localName, this.ownerDocument);
    this.attributes.forEach((value, name) => copy.attributes.set(name, value));
    if (deep) this.childNodes.forEach((node) => copy.appendChild(node.cloneNode(true)));
    return copy;
  }
}

function createDocument() {
  const doc = new FakeNode(9, null);
  doc.ownerDocument = doc;
  doc.createElement = (tag) => new FakeElement(tag, doc);
  doc.createTextNode = (text) => new FakeText(text, doc);
  doc.createDocumentFragment = () => new FakeFragment(doc);
  doc.body = doc.createElement('body');
  doc.documentElement = doc.createElement('html');
  doc.documentElement.appendChild(doc.body);
  doc.childNodes = [doc.documentElement];
  doc.documentElement.parentNode = doc;
  doc.listeners = {};
  doc.addEventListener = (type, fn) => {
    doc.listeners[type] = doc.listeners[type] || [];
    doc.listeners[type].push(fn);
  };
  return doc;
}

// The DOM helpers of static/js/certmate.js (CertMate.el, fragment,
// keepContent, statusBadgeNode and the rest of that block), read from the
// file and run against `document`: a harness that stubs CertMate gets the
// real builders, not a copy that could drift from them.
function builders(document) {
  const source = fs.readFileSync(path.join(__dirname, '..', 'static', 'js', 'certmate.js'), 'utf8');
  const start = source.indexOf('    var CM = {};');
  const end = source.indexOf('    // ── Toast Notifications');
  if (start < 0 || end < 0) throw new Error('fake_dom: the CertMate DOM helpers were not found in certmate.js');
  const context = { document };
  vm.createContext(context);
  return vm.runInContext('(function () {\n' + source.slice(start, end) + '\nreturn CM;\n})()', context);
}

module.exports = { createDocument, builders, FakeElement };
