const original = {
    name: window.location.search
};

const copied = { ...original };

element.innerHTML = copied.name;
