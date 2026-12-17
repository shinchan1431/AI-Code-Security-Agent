const original = {
    name: window.location.search
};

const copied = { ...original, name: "safe text" };

element.innerHTML = copied.name;
