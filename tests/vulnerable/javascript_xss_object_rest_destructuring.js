const user = {
    name: window.location.search,
    age: 20
};

const { age, ...rest } = user;

element.innerHTML = rest.name;
