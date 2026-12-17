const original = {
    profile: {
        name: window.location.search
    }
};

const copied = { ...original };

element.innerHTML = copied.profile.name;
