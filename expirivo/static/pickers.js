// Searchable dropdowns (Select2) for the currency and owner fields.
// Without JavaScript the currency select and the owner text input work as they are.
(function () {
  "use strict";
  var $ = window.jQuery;
  if (!$ || !$.fn.select2) { return; }

  // Select2 reports changes through jQuery only; the rest of the app listens for native events.
  function announce(el, type) { el.dispatchEvent(new Event(type, { bubbles: true })); }

  function attach(select, options) {
    var $select = $(select);
    options.width = "100%";
    // inside the field, so the list stays above a modal dialog
    options.dropdownParent = $(select.closest(".field") || document.body);
    $select.select2(options);
    $select.on("select2:select select2:clear", function () {
      window.setTimeout(function () { announce(select, "change"); }, 0);
    });
  }

  function currency(select) {
    attach(select, {});
  }

  // The text input stays the submitted field; the dropdown writes into it.
  function owner(input) {
    var list = input.list;
    if (!list) { return; }
    var select = document.createElement("select");
    select.id = input.id + "-pick";
    select.setAttribute("aria-describedby", input.getAttribute("aria-describedby") || "");
    select.appendChild(new Option("", ""));
    var seen = false;
    Array.from(list.options).forEach(function (o) {
      var option = new Option(o.label && o.label !== o.value ? o.value + " (" + o.label + ")" : o.value, o.value);
      seen = seen || o.value === input.value;
      select.appendChild(option);
    });
    if (input.value && !seen) { select.appendChild(new Option(input.value, input.value)); }
    select.value = input.value;

    var wrapper = input.closest(".input-icon") || input;
    wrapper.hidden = true;
    wrapper.parentNode.insertBefore(select, wrapper.nextSibling);
    var label = document.querySelector('label[for="' + input.id + '"]');
    if (label) { label.htmlFor = select.id; }

    attach(select, { tags: true, allowClear: true, placeholder: "Person or team", maximumInputLength: 100 });

    function write(value) {
      input.value = value;
      announce(input, "input");
    }
    var picking = false;
    var $select = $(select);
    $select.on("select2:selecting", function () { picking = true; });
    $select.on("change", function () { write(select.value); });
    // a name typed and left without pressing Enter is still the owner
    $select.on("select2:closing", function () {
      var search = select.parentNode.querySelector(".select2-search__field");
      var typed = search ? search.value.trim() : "";
      if (!picking && typed) {
        select.appendChild(new Option(typed, typed, true, true));
        $select.trigger("change");
      }
      picking = false;
    });
  }

  function enhance(root) {
    root.querySelectorAll('select[name="currency"]:not(.select2-hidden-accessible)').forEach(currency);
    root.querySelectorAll('input[name="owner"][list]:not([data-picker])').forEach(function (input) {
      if (!input.closest("#item-form")) { return; }
      input.setAttribute("data-picker", "");
      owner(input);
    });
  }

  enhance(document);
  document.addEventListener("htmx:afterSwap", function (ev) { enhance(ev.detail.target || document); });
})();
