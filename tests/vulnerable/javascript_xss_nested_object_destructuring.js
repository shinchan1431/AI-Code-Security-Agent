const user = {
    profile: {
        name: window.location.search
    }
};

const {
    profile: { name }
} = user;

element.innerHTML = name;
