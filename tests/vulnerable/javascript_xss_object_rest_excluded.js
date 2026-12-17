const user = {
    name: window.location.search,
    age: 20
};

const { name, ...rest } = user;

element.innerHTML = rest.name;
