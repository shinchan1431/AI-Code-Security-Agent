const first = {
    name: "Alice"
};

const second = {
    content: window.location.search
};

const copied = { ...first, ...second };

element.innerHTML = copied.content;
