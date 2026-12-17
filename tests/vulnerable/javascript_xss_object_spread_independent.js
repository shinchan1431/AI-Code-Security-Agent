const original = {
    name: window.location.search
};

const copied = { ...original };
copied.name = "safe text";

element.innerHTML = original.name;
