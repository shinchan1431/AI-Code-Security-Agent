const original = {
    name: window.location.search
};

const copied = { name: "safe", ...original };

element.innerHTML = copied.name;
